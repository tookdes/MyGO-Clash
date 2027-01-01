package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/service"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
)

func TestExclusiveHandoffFailure(t *testing.T) {
	for _, fault := range []string{"listener", "launch", "proxy", "cancel", "superseded"} {
		t.Run(fault, func(t *testing.T) {
			a, l := wakeApp(t)
			path := filepath.Join(t.TempDir(), "settings.json")
			var err error
			a.settings, err = config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			toTun := fault != "proxy"
			if _, _, err = a.settings.Update(func(s *config.Settings) {
				s.Notifications = false
				s.Tun.Enabled, s.SystemProxy.Enabled, s.SystemProxy.Guard = !toTun, toTun, true
			}); err != nil {
				t.Fatal(err)
			}
			a.setSysProxy = func(p sysproxy.Proxy) error {
				if fault == "proxy" && p.Enabled {
					return errors.New("OS refused")
				}
				return nil
			}
			mode := "sidecar"
			if !toTun {
				mode = "service"
			}
			if err = a.core.Start(a.ctx, a.coreLauncher(mode)); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(a.ctx)
			defer cancel()
			l.available.Store(true)
			l.failTun.Store(fault == "listener")
			l.failStart.Store(fault == "launch")
			if fault == "cancel" || fault == "superseded" {
				a.probeService = func(ctx context.Context, slug string) (service.Status, error) {
					if fault == "superseded" {
						if _, e := a.requestSystemProxy(a.ctx, false); e != nil {
							t.Fatal(e)
						}
					}
					cancel()
					return wakeService(ctx, slug)
				}
			}
			if _, err = a.switchTakeover(ctx, toTun); err == nil {
				t.Fatal("unconfirmed takeover succeeded")
			}
			disk, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			st := disk.Get()
			if fault == "superseded" {
				if st.SystemProxy.Enabled || st.Tun.Enabled || a.snapshot().SystemProxy || a.snapshot().Tun {
					t.Fatal("rollback overrode a newer disable or left the failed request pending")
				}
				return
			}
			if st.Tun.Enabled == toTun || st.SystemProxy.Enabled != toTun {
				t.Fatalf("persisted tun=%t proxy=%t", st.Tun.Enabled, st.SystemProxy.Enabled)
			}
			l.failTun.Store(false)
			if fault == "listener" {
				time.Sleep(3200 * time.Millisecond) // actual delayed listener callback
			}
			s := a.snapshot()
			if !s.Ready || s.Tun == toTun || s.SystemProxy != toTun || a.proxyRetry != nil {
				t.Fatalf("lost original route: ready=%t tun=%t proxy=%t retry=%v", s.Ready, s.Tun, s.SystemProxy, a.proxyRetry)
			}
		})
	}
}

func TestExclusiveHandoffStaleServiceProbe(t *testing.T) {
	if !serviceSupported() {
		t.Skip("requires a service-capable platform")
	}
	for _, cycle := range []bool{false, true} {
		a, _ := wakeApp(t)
		if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.Enabled = false; s.SystemProxy.Enabled = true; s.Tun.MTU = 1420 }); err != nil {
			t.Fatal(err)
		}
		a.setSysProxy = func(sysproxy.Proxy) error { return nil }
		if err := a.core.Start(a.ctx, a.coreLauncher("sidecar")); err != nil {
			t.Fatal(err)
		}
		a.updateState(func(s *AppState) { s.Service = ServiceState{} })
		called := false
		a.probeService = func(context.Context, string) (service.Status, error) {
			called = true
			// New intent is already durable, its settingsChanged callback has
			// not yet run. The earlier probe must not undo it, even after ABA.
			if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.MTU = 1430 }); err != nil {
				t.Fatal(err)
			}
			if cycle {
				if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.MTU = 1420 }); err != nil {
					t.Fatal(err)
				}
			}
			return service.Status{}, errors.New("service offline")
		}
		_, err := a.switchTakeover(a.ctx, true)
		if st := a.settings.Get(); !called || err == nil || !st.Tun.Enabled || !st.SystemProxy.Enabled || !a.snapshot().SystemProxy {
			t.Fatalf("stale probe overwrote the newer route: called=%t cycle=%t tun=%t proxy=%t err=%v", called, cycle, st.Tun.Enabled, st.SystemProxy.Enabled, err)
		}
	}
}

func TestExclusiveHandoffKeepsOrdinaryTunRetry(t *testing.T) {
	a, l := wakeApp(t)
	l.failTun.Store(true)
	l.available.Store(true)
	a.setSysProxy = func(sysproxy.Proxy) error { return nil }
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.SystemProxy.Enabled = true }); err != nil {
		t.Fatal(err)
	}
	if err := a.core.Start(a.ctx, a.coreLauncher("service")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.switchTakeover(a.ctx, true); !errors.Is(err, errTunUnavailable) {
		t.Fatal(err)
	}
	st := a.settings.Get()
	if !st.Tun.Enabled || !st.SystemProxy.Enabled || !a.snapshot().SystemProxy {
		t.Fatal("handoff cancelled an independent pending request")
	}
	l.failTun.Store(false)
	if err := a.retryTun(a.ctx); err != nil || !a.snapshot().Tun || !a.snapshot().SystemProxy {
		t.Fatal("ordinary retry no longer works", err)
	}
}

func TestQuitReservesFinalRestore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		a := proxySwitchApp(t, func(p sysproxy.Proxy) error {
			if p.Enabled {
				t.Fatal("unexpected takeover")
			}
			calls++
			if calls == 1 {
				time.Sleep(quitRestoreBudget - quitRestoreReserve)
				return context.DeadlineExceeded
			}
			return nil
		})
		a.updateState(func(s *AppState) { s.SystemProxy = true })
		a.quitDeadline = time.Now().Add(quitRestoreBudget - quitRestoreReserve)
		done := make(chan struct{})
		a.releaseSystem()
		close(done)
		if !a.proxyPending {
			t.Fatal("lost the pending restore")
		}
		time.Sleep(quitRestoreBudget) // delayed window teardown
		a.finishSystemRestore(done)
		if time.Until(a.quitDeadline) != quitRestoreReserve || calls != 2 || a.proxyPending {
			t.Fatal(time.Until(a.quitDeadline), calls, a.proxyPending)
		}
	})
}
