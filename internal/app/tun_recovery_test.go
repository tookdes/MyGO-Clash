package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/service"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

type wakeCore struct {
	*startupLauncher
	available  atomic.Bool
	privileged atomic.Bool
	failStart  atomic.Bool
	failTun    atomic.Bool
	failRead   atomic.Bool
	applies    atomic.Int32
}

type wakeLauncher struct {
	*wakeCore
	mode string
}

func (l wakeLauncher) Mode() string { return l.mode }

func (l wakeLauncher) Start(ctx context.Context, boot coreapi.Bootstrap) (coremgr.Process, error) {
	if l.mode == "service" && l.failStart.Load() {
		return nil, errors.New("service start failed")
	}
	l.privileged.Store(l.mode == "service")
	return l.startupLauncher.Start(ctx, boot)
}

func wakeService(context.Context, string) (service.Status, error) {
	return service.Status{Version: Version, Revision: service.Revision, UpdateKey: service.UpdateKey, Updates: service.UpdateKey != ""}, nil
}

func wakeApp(t *testing.T) (*App, *wakeCore) {
	t.Helper()
	l := &wakeCore{}
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"pid":42,"features":1,"privileged":%t}`, l.privileged.Load())
	})
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		var req coreapi.ApplyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		cfg, err := yamlx.Parse([]byte(req.Config))
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		tun, _ := cfg.Map("tun").Bool("enable")
		if tun && !l.privileged.Load() {
			t.Error("requested TUN from an unprivileged sidecar")
		}
		l.applies.Add(1)
		fmt.Fprintf(w, `{"mixedPort":7897,"tunEnabled":%t}`, tun && !l.failTun.Load())
	})
	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		if l.failRead.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"mixed-port":7897,"tun":{"enable":%t}}`, l.privileged.Load() && !l.failTun.Load())
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"proxies":{"G":{"type":"Selector","now":"B","all":["A","B"]}}}`)
	})
	a, launcher := startupApp(t, mux)
	l.startupLauncher = launcher
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.Enabled = true; s.SystemProxy.Enabled = false }); err != nil {
		t.Fatal(err)
	}
	a.newLauncher = func(mode string) coremgr.Launcher {
		return wakeLauncher{l, mode}
	}
	a.serviceUpdate.Store(true) // no online self-update during rejection tests
	a.probeService = func(ctx context.Context, slug string) (service.Status, error) {
		if l.available.Load() {
			return wakeService(ctx, slug)
		}
		return service.Status{}, context.DeadlineExceeded
	}
	t.Cleanup(func() {
		a.mu.Lock()
		a.quitting = true
		if a.wakeTimer != nil {
			a.wakeTimer.Stop()
		}
		a.mu.Unlock()
		a.startMu.Lock()
		if a.stopCoreRetry != nil {
			a.stopCoreRetry()
		}
		a.startMu.Unlock()
	})
	return a, l
}

func TestWakeServiceTimeoutKeepsActiveTun(t *testing.T) {
	a, l := wakeApp(t)
	if err := a.core.Start(a.ctx, a.coreLauncher("service")); err != nil || !a.snapshot().Tun {
		t.Fatalf("initial service: %v %+v", err, a.snapshot())
	}
	before := a.core.Client()
	a.startCore(a.ctx)
	if before != a.core.Client() || !a.snapshot().Tun || l.starts.Load() != 1 {
		t.Fatalf("a status timeout replaced a working service: starts=%d state=%+v", l.starts.Load(), a.core.State())
	}
}

// Exercise the same launcher selection, manager and listener readback on
// every host. Use the actual delayed callback, not just a plan assertion.
func startForOS(a *App, goos string) error {
	a.startMu.Lock()
	defer a.startMu.Unlock()
	return a.startWithRecoveryLocked(a.ctx, a.coreRestartIntent, func(ctx context.Context) coreLaunchPlan {
		return a.launcherFor(ctx, goos)
	}, a.launchCorePlan)
}

func TestWakeEndToEndRecovery(t *testing.T) {
	for _, scenario := range []string{"darwin active", "darwin cold", "windows fallback", "darwin listener", "windows failed start", "legacy healthy"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			a, l := wakeApp(t)
			recovered := make(chan struct{}, 1)
			var watch atomic.Bool
			a.core.OnState = func(s coremgr.State) {
				a.onCoreState(s)
				if watch.Load() && s.Status == coremgr.StatusRunning && s.Privileged && a.snapshot().Tun {
					select {
					case recovered <- struct{}{}:
					default:
					}
				}
			}
			wantStarts, wantApplies := int32(2), int32(2)
			switch scenario {
			case "darwin cold":
				// No incumbent: the actual Manager supervisor, not a second
				// app retry loop, must retain and retry the checked launcher.
				wantStarts, wantApplies = 1, 1
				if err := startForOS(a, "darwin"); !errors.Is(err, context.DeadlineExceeded) || a.core.State().Mode != "service" || a.stopCoreRetry != nil || l.starts.Load() != 0 {
					t.Fatalf("unexpected cold fallback: %v %+v", err, a.snapshot())
				}
			case "darwin active", "legacy healthy":
				l.available.Store(true)
				if err := startForOS(a, "darwin"); err != nil || !a.snapshot().Tun {
					t.Fatalf("initial: %v %+v", err, a.snapshot())
				}
				if scenario == "legacy healthy" {
					before := a.core.Client()
					l.available.Store(false)
					a.startMu.Lock()
					defer a.startMu.Unlock()
					if err := a.recoverLiveTunLocked(before, a.tunEpoch.Load(), true); err != nil || !a.snapshot().Tun || a.core.Client() != before || l.starts.Load() != 1 || l.applies.Load() != 1 || a.stopCoreRetry != nil {
						t.Fatalf("healthy legacy listener disturbed: %v %+v", err, a.snapshot())
					}
					return
				}
				before := a.core.Client()
				l.available.Store(false)
				if err := startForOS(a, "darwin"); !errors.Is(err, errServiceRestartDeferred) || before != a.core.Client() || !a.snapshot().Tun || a.snapshot().Service.Error == "" {
					t.Fatalf("lost active TUN: %v %+v", err, a.snapshot())
				}
			case "windows fallback", "windows failed start":
				if scenario == "windows failed start" {
					l.available.Store(true)
					l.failStart.Store(true)
				}
				if err := startForOS(a, "windows"); !errors.Is(err, errServiceRestartDeferred) || a.core.State().Mode != "sidecar" || !a.snapshot().Ready || a.snapshot().Tun {
					t.Fatalf("expected mixed-only fallback: %v %+v", err, a.snapshot())
				}
			case "darwin listener":
				wantStarts = 1
				l.available.Store(true)
				l.failTun.Store(true)
				if err := startForOS(a, "darwin"); !errors.Is(err, errTunUnavailable) || !a.snapshot().Ready || a.snapshot().Tun || a.proxyURL() == "" {
					t.Fatalf("failed listener misreported: %v %+v", err, a.snapshot())
				}
			}
			watch.Store(true)
			l.failStart.Store(false)
			l.failTun.Store(false)
			l.available.Store(true)
			select {
			case <-recovered:
			case <-time.After(25 * time.Second): // supervisor's first health tick + restart backoff
				t.Fatalf("no automatic recovery: %+v", a.snapshot())
			}
			a.startMu.Lock()
			defer a.startMu.Unlock()
			s := a.snapshot()
			if a.stopCoreRetry != nil || !s.Tun || !s.Ready || !s.Service.Usable() || s.SystemProxy || s.ConfigError != "" || s.Core.Mode != "service" || !s.Core.Privileged || l.starts.Load() != wantStarts || l.applies.Load() != wantApplies {
				t.Fatalf("starts=%d applies=%d state=%+v", l.starts.Load(), l.applies.Load(), s)
			}
		})
	}
}

func TestWakeLegacyUnknownKeepsCore(t *testing.T) {
	a, l := wakeApp(t)
	if err := a.core.Start(a.ctx, a.coreLauncher("service")); err != nil || !a.snapshot().Tun {
		t.Fatal("initial service", err, a.snapshot())
	}
	l.available.Store(true)
	l.failRead.Store(true)
	before := a.core.Client()
	a.startMu.Lock()
	defer a.startMu.Unlock()
	err := a.recoverLiveTunLocked(before, a.tunEpoch.Load(), true)
	if !errors.Is(err, errTunProbe) || a.core.Client() != before || l.starts.Load() != 1 || l.applies.Load() != 1 || !a.snapshot().Ready || a.stopCoreRetry != nil {
		t.Fatal("inconclusive legacy check triggered a replacement", err, a.snapshot())
	}
}

func TestTunSlowRetryAfterMissingListener(t *testing.T) {
	a, l := wakeApp(t)
	l.available.Store(true)
	l.failTun.Store(true)
	if err := startForOS(a, "darwin"); !errors.Is(err, errTunUnavailable) {
		t.Fatal(err)
	}
	a.startMu.Lock()
	defer a.startMu.Unlock()
	session, c := a.core.Checks()
	now, epoch := time.Now(), a.tunEpoch.Load()
	next := now.Add(tunSlowRetry)
	l.failTun.Store(false)
	a.pollTunLocked(session, c, epoch, now.Add(30*time.Second), next)
	if l.applies.Load() != 1 || a.snapshot().Tun {
		t.Fatal("early full apply")
	}
	a.pollTunLocked(session, c, epoch, next, next)
	if !a.snapshot().Tun || a.core.Client() != c || l.applies.Load() != 2 || l.starts.Load() != 1 {
		t.Fatal("no in-place recovery after fast retries", a.snapshot())
	}
}

func TestWakeTimeoutThenLateInterface(t *testing.T) {
	t.Parallel()
	a, l := wakeApp(t)
	var statusCalls atomic.Int32
	probeLost := make(chan struct{})
	listenerFailed := make(chan struct{}, 1)
	restored := make(chan struct{}, 1)
	a.probeService = func(ctx context.Context, slug string) (service.Status, error) {
		if statusCalls.Add(1) == 1 {
			close(probeLost)
			return service.Status{}, context.DeadlineExceeded
		}
		return wakeService(ctx, slug)
	}
	a.core.OnState = func(s coremgr.State) {
		a.onCoreState(s)
		if s.Status != coremgr.StatusRunning || l.applies.Load() < 2 {
			return
		}
		done := listenerFailed
		if a.snapshot().Tun {
			done = restored
		}
		select {
		case done <- struct{}{}:
		default:
		}
	}
	if err := a.core.Start(a.ctx, a.coreLauncher("service")); err != nil || !a.snapshot().Tun {
		t.Fatal("initial service", err, a.snapshot())
	}
	before := a.core.Client()
	l.failTun.Store(true)
	a.startMu.Lock()
	err := a.recoverLiveTunLocked(before, a.tunEpoch.Load(), true)
	a.startMu.Unlock()
	if !errors.Is(err, errTunUnavailable) || a.snapshot().Tun {
		t.Fatal("disabled legacy listener advertised as healthy", err, a.snapshot())
	}
	await := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(16 * time.Second):
			t.Fatalf("stalled: probes=%d starts=%d applies=%d state=%+v", statusCalls.Load(), l.starts.Load(), l.applies.Load(), a.snapshot())
		}
	}
	await(probeLost)
	a.startMu.Lock() // the wake probe must finish without a replacement
	// The legacy core explicitly reported TUN off. A helper timeout must
	// not retire its working mixed listener or start another supervisor.
	s := a.snapshot()
	preserved := a.core.Client() == before && s.Ready && !s.Tun && s.ConfigError == errTunUnavailable.Error() && a.stopCoreRetry == nil && l.starts.Load() == 1
	a.startMu.Unlock()
	if !preserved {
		t.Fatal("wake retired the active service on a transient timeout")
	}
	await(listenerFailed)
	if s := a.snapshot(); !s.Ready || s.Tun || s.ConfigError != errTunUnavailable.Error() || s.Core.Mode != "service" || s.SystemProxy {
		t.Fatalf("false takeover: %+v", s)
	}
	l.failTun.Store(false)
	await(restored)
	if s := a.snapshot(); !s.Ready || !s.Tun || s.SystemProxy || s.ConfigError != "" || a.core.Client() != before || l.starts.Load() != 1 || l.applies.Load() != 3 {
		t.Fatalf("recovery restarted the core again or failed: %+v", s)
	}
}

func TestWakeManualRetryPromotesSidecar(t *testing.T) {
	for _, entry := range []string{"control", "window", "tray", "dashboard"} {
		t.Run(entry, func(t *testing.T) {
			a, l := wakeApp(t)
			if err := startForOS(a, "windows"); !errors.Is(err, errServiceRestartDeferred) {
				t.Fatal(err)
			}
			l.available.Store(true)
			a.checkService(a.ctx)
			if !a.snapshot().TunAvailable || !a.retryMissingTun() {
				t.Fatal("a newly available service is not offered for retry")
			}
			var err error
			switch entry {
			case "control":
				_, err = ctlTun(a.ctx, a, []byte(`{"on":true}`))
			case "window":
				a.ready = make(chan struct{})
				close(a.ready)
				_, err = (SettingsService{a}).Patch(a.ctx, map[string]any{"tun": map[string]any{"enabled": true}})
			case "tray":
				a.toggleTun("tray")
			case "dashboard":
				_, err = a.switchTakeover(a.ctx, true)
			}
			if err != nil || !a.snapshot().Tun || !a.settings.Get().Tun.Enabled || a.core.State().Mode != "service" || a.stopCoreRetry != nil || l.starts.Load() != 2 {
				t.Fatalf("retry failed: %v, starts=%d, state=%+v", err, l.starts.Load(), a.snapshot())
			}
		})
	}
}

func TestWakeListenerRetryRespectsUserAndSession(t *testing.T) {
	for _, change := range []string{"disable", "manual retry", "replace", "sidecar"} {
		t.Run(change, func(t *testing.T) {
			a, l := wakeApp(t)
			l.available.Store(true)
			l.failTun.Store(true)
			if err := startForOS(a, "darwin"); !errors.Is(err, errTunUnavailable) {
				t.Fatal(err)
			}
			session, _ := a.core.Checks()
			l.failTun.Store(false)
			switch change {
			case "disable":
				a.setTun("tray", false)
			case "manual retry":
				a.setTun("tray", true)
			case "replace":
				l.failTun.Store(true)
				if err := startForOS(a, "darwin"); !errors.Is(err, errTunUnavailable) {
					t.Fatal(err)
				}
			case "sidecar":
				if _, _, err := a.settings.Update(func(s *config.Settings) { s.CoreMode = "sidecar" }); err != nil {
					t.Fatal(err)
				}
			}
			before := l.applies.Load()
			if err := a.applyAttempt(a.ctx, nil, false, session, 1); err != nil || l.applies.Load() != before || a.snapshot().Tun != (change == "manual retry") {
				t.Fatalf("stale listener retry: err=%v applies=%d state=%+v", err, l.applies.Load(), a.snapshot())
			}
		})
	}
}

func TestDarwinRequiredLaunchNeverFallsBack(t *testing.T) {
	for _, fault := range []string{"timeout", "wrong key", "bad revision", "start failed"} {
		t.Run(fault, func(t *testing.T) {
			a, l := wakeApp(t)
			var probes int
			a.probeService = func(ctx context.Context, slug string) (service.Status, error) {
				probes++
				s, err := wakeService(ctx, slug)
				if probes > 1 {
					switch fault {
					case "timeout":
						err = context.DeadlineExceeded
					case "wrong key":
						s.UpdateKey += "other"
					case "bad revision":
						s.Revision--
					case "start failed":
						l.failStart.Store(true)
					}
				}
				return s, err
			}
			if err := startForOS(a, "darwin"); err == nil || l.starts.Load() != 0 || a.snapshot().Ready || a.core.State().Mode != "service" || probes != 2 {
				t.Fatalf("err=%v, probes=%d starts=%d state=%+v", err, probes, l.starts.Load(), a.snapshot())
			}
		})
	}
}

func TestWakeFirstProbeSuperseded(t *testing.T) {
	for _, change := range []string{"disable", "mode", "off-on", "quit"} {
		t.Run(change, func(t *testing.T) {
			a, l := wakeApp(t)
			if err := a.core.Start(a.ctx, a.coreLauncher("service")); err != nil {
				t.Fatal(err)
			}
			before := a.core.Client()
			a.probeService = func(ctx context.Context, slug string) (service.Status, error) {
				switch change {
				case "disable", "off-on":
					if _, err := a.updateSettings(ctx, func(s *config.Settings) { s.Tun.Enabled = false }); err != nil {
						t.Fatal(err)
					}
					if change == "off-on" {
						if _, err := a.updateSettings(ctx, func(s *config.Settings) { s.Tun.Enabled = true }); err != nil {
							t.Fatal(err)
						}
					}
				case "mode":
					if _, _, err := a.settings.Update(func(s *config.Settings) { s.CoreMode = "sidecar" }); err != nil {
						t.Fatal(err)
					}
				case "quit":
					a.mu.Lock()
					a.quitting = true
					a.mu.Unlock()
				}
				return wakeService(ctx, slug)
			}
			if err := startForOS(a, "darwin"); !errors.Is(err, context.Canceled) || before != a.core.Client() || l.starts.Load() != 1 || a.stopCoreRetry != nil || a.snapshot().Tun != a.settings.Get().Tun.Enabled {
				t.Fatalf("stale recovery: err=%v starts=%d state=%+v", err, l.starts.Load(), a.snapshot())
			}
		})
	}
}
