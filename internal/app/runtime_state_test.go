package app

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/service"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
)

// The production diagnostic path intentionally uses TryLock. Wait only
// for an available observation, not for a desired state or counter.
func availableRuntimeReport(t *testing.T, a *App) diagnosticReport {
	t.Helper()
	var d diagnosticReport
	awaitNative(t, "reconciler diagnostic snapshot", func() bool { d = a.diagnosticReport(); return d.Recovery.Available })
	return d
}

func TestRuntimeFenceSameSessionReload(t *testing.T) {
	a, l := wakeApp(t)
	var writes atomic.Int32
	a.setSysProxy = func(sysproxy.Proxy) error { writes.Add(1); return nil }
	l.available.Store(true)
	if err := a.core.Start(t.Context(), a.coreLauncher("service")); err != nil || !a.snapshot().Tun {
		t.Fatal("startup", err)
	}
	old := a.tunFence()
	if old.session == 0 || old.intent == 0 || old.client == nil {
		t.Fatal("missing runtime identity")
	}
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.SystemProxy.Enabled = true; s.SystemProxy.Guard = true }); err != nil {
		t.Fatal(err)
	}
	want := sysproxy.Proxy{Enabled: true, Port: 7897, Host: a.settings.Get().SystemProxy.Host}
	lateWrite := a.bindProxyRepair()
	if err := a.applyConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	now := a.tunFence()
	if now.client != old.client || now.session != old.session || now.intent <= old.intent || old.current(a) {
		t.Fatal("same-session commit did not retire old authority")
	}
	before := writes.Load()
	if err := lateWrite(want); !errors.Is(err, context.Canceled) || writes.Load() != before {
		t.Fatal("delayed guard wrote through a reload", err)
	}
	l.failRead.Store(true)
	a.startMu.Lock()
	err := a.recoverTunFor(old, true)
	a.startMu.Unlock()
	if !errors.Is(err, context.Canceled) || !a.snapshot().Tun || l.applies.Load() != 2 || l.starts.Load() != 1 {
		t.Fatal("stale wake touched the running tunnel", err)
	}
	a.startMu.Lock()
	err = a.recoverTunFor(now, true)
	a.startMu.Unlock()
	if !errors.Is(err, errTunProbe) {
		t.Fatal("current wake did not reach mocked listener", err)
	}
	if d := availableRuntimeReport(t, a); d.Recovery.IntentGen != now.intent || d.Observed.Session != now.session || d.Recovery.Phase != "ready" || d.Recovery.Scheduled < 2 {
		t.Fatalf("missing reconciler state: %+v", d.Recovery)
	}
	if err := a.bindProxyRepair()(want); err != nil || writes.Load() != before+1 {
		t.Fatal("fresh guard was disabled", err)
	}
}

func TestRuntimeFenceSavedTunABADuringProbe(t *testing.T) {
	a, l := wakeApp(t)
	l.failTun.Store(true)
	l.available.Store(true)
	if err := a.core.Start(t.Context(), a.coreLauncher("service")); err != nil || a.snapshot().Tun {
		t.Fatal("startup", err)
	}
	if d := availableRuntimeReport(t, a); d.Recovery.Phase != "degraded" {
		t.Fatal("false ready state", d.Recovery)
	}
	a.startMu.Lock()
	defer a.startMu.Unlock()
	session, _ := a.core.Checks()
	before := a.tunFence()
	a.probeService = func(ctx context.Context, slug string) (service.Status, error) {
		// Persist both changes without advancing the older callback epoch.
		for range 2 {
			if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.StrictRoute = !s.Tun.StrictRoute }); err != nil {
				t.Fatal(err)
			}
		}
		return wakeService(ctx, slug)
	}
	l.failTun.Store(false)
	a.reconcileTunLocked(before, session, 1)
	after := a.tunFence()
	if after.runtimeFence != before.runtimeFence || after.epoch != before.epoch || after.revision != before.revision+2 || l.applies.Load() != 1 || a.snapshot().Tun {
		t.Fatal("old probe submitted a write after saved A-B-A", l.applies.Load())
	}
	a.probeService = wakeService
	a.reconcileTunLocked(after, session, 1)
	if l.applies.Load() != 2 || !a.snapshot().Tun || l.starts.Load() != 1 {
		t.Fatal("new generation did not recover in place")
	}
}

func TestRuntimeFenceApplyBudgetAcrossSessions(t *testing.T) {
	a, l := wakeApp(t)
	if err := a.core.Start(t.Context(), a.coreLauncher("service")); err != nil {
		t.Fatal(err)
	}
	old := a.runtimeFence()
	p := &applyRecovery{client: old.client, epoch: a.tunEpoch.Load(), failures: 3}
	a.applyMu.Lock()
	a.scheduleApplyRecovery(p)
	a.applyMu.Unlock()
	if !a.core.BeginSwitch(old.client) || !a.core.Configured(old.client, nil) {
		t.Fatal("session transition failed")
	}
	a.applyMu.Lock()
	a.watchReadySession(old.client)
	transferred := a.applyRetry
	a.applyMu.Unlock()
	if transferred == nil || transferred == p || !transferred.owner.current(a) || transferred.delay != p.delay {
		t.Fatal("new session did not inherit the pending deadline without backoff")
	}
	if err := a.runApply(t.Context(), nil, false, nil, 0, p); err != nil {
		t.Fatal(err)
	}
	a.applyMu.Lock()
	next := a.applyRetry
	a.applyMu.Unlock()
	if next == nil || next == p || next.failures != 3 || next.owner.session == old.session || !next.owner.current(a) || l.applies.Load() != 1 {
		t.Fatal("late apply spent or reset the budget")
	}
	if d := availableRuntimeReport(t, a); d.Recovery.Phase != "backoff" || d.Recovery.Failures != 3 {
		t.Fatal("unreported retry", d.Recovery)
	}
	if err := a.applyConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := a.runApply(t.Context(), nil, false, nil, 0, next); err != nil || l.applies.Load() != 2 || a.applyRetry != nil {
		t.Fatal("superseded retry replaced newer commit", err)
	}
}

func TestRuntimeFenceProxyTimerAndGuard(t *testing.T) {
	a, _ := wakeApp(t)
	var writes atomic.Int32
	a.setSysProxy = func(sysproxy.Proxy) error { writes.Add(1); return nil }
	if err := a.core.Start(t.Context(), a.coreLauncher("service")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.SystemProxy.Enabled = true; s.SystemProxy.Guard = true }); err != nil {
		t.Fatal(err)
	}
	want := sysproxy.Proxy{Enabled: true, Port: 7897, Host: a.settings.Get().SystemProxy.Host}
	write := a.bindProxyRepair()
	a.sysproxyMu.Lock()
	a.proxyRetryWait = 20 * time.Second
	a.scheduleProxyRetry(true)
	a.sysproxyMu.Unlock()
	for _, on := range []bool{false, true} {
		if _, _, err := a.settings.RequestSystemProxy(on); err != nil {
			t.Fatal(err)
		}
	}
	if err := write(want); !errors.Is(err, context.Canceled) {
		t.Fatal("intervening saved proxy intent ignored", err)
	}
	// Claim the actual job as if the alarm had just dispatched it. Keep
	// its serial current: Stop would test the wrong (timer-only) fence.
	fire := func() {
		t.Helper()
		r := &a.reconcile
		r.mu.Lock()
		j := r.jobs[workProxy]
		r.jobs[workProxy] = nil
		r.arm()
		r.mu.Unlock()
		if j == nil {
			t.Fatal("lost pending guard repair")
		}
		j.run(j)
	}
	fire()
	if writes.Load() != 0 || a.proxyRetry == nil {
		t.Fatal("stale retry wrote or abandoned repair")
	}
	fire()
	if writes.Load() != 1 || a.proxyRetry != nil || !a.snapshot().SystemProxy {
		t.Fatal("fresh repair failed")
	}
}

func TestRuntimeFenceDeferredServiceProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := &App{ctx: ctx}
		var calls, starts int
		// The initial call and every retry run under startMu. Snapshot all
		// three fields under the same lock before advancing to another tick.
		inspect := func() (int, int, bool) {
			a.startMu.Lock()
			defer a.startMu.Unlock()
			return calls, starts, a.stopCoreRetry != nil
		}
		plan := func(context.Context) coreLaunchPlan {
			calls++
			if calls == 2 {
				a.reconcile.intent.Add(1)
			}
			return coreLaunchPlan{required: true, keepRunning: calls == 1, serviceReady: calls > 1}
		}
		launch := func(context.Context, coreLaunchPlan) error { starts++; return nil }
		a.startMu.Lock()
		err := a.startWithRecoveryLocked(ctx, func() restartIntent { return restartIntent{mode: "service", tun: true} }, plan, launch)
		a.startMu.Unlock()
		if !errors.Is(err, errServiceRestartDeferred) {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if probes, launches, pending := inspect(); probes != 2 || launches != 0 || !pending {
			t.Fatal("launched on stale positive probe or lost retry", probes, launches, pending)
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if probes, launches, pending := inspect(); probes != 3 || launches != 1 || pending {
			t.Fatal("fresh service probe lost", probes, launches, pending)
		}
	})
}
