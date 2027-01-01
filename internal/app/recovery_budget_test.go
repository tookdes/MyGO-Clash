package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestBoundFullApplyRecovery(t *testing.T) {
	for _, code := range []int{424, 503, 200} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			var attempts atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				if attempts.Add(1) > maxApplyFailures {
					fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
				} else if code == 200 {
					fmt.Fprint(w, `{"mixedPort":6666,"tunEnabled":false}`)
				} else {
					http.Error(w, "temporary failure", code)
				}
			})
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
			a, launcher := startupApp(t, mux)
			if err := a.core.Start(t.Context(), launcher); err != nil {
				t.Fatal(err)
			}
			for i := 1; i < maxApplyFailures; i++ {
				a.applyMu.Lock()
				p := a.applyRetry
				if p != nil {
					p.timer.Stop()
				}
				a.applyMu.Unlock()
				if p == nil || p.failures != i {
					t.Fatalf("lost retry budget at %d", i)
				}
				if i == 2 {
					// A TUN change during a lightweight probe must not retire
					// the budget or let the next automatic request start over.
					a.tunEpoch.Add(1)
					a.applyMu.Lock()
					a.scheduleApplyRecovery(p)
					next := a.applyRetry
					a.applyMu.Unlock()
					if next == nil || p == next || next.failures != i || !next.timer.Stop() {
						t.Fatal("lost pending automatic budget across TUN change")
					}
					p = next
				}
				if err := a.applyTo(t.Context(), nil, false); !errors.Is(err, errApplyDeferred) || a.applyRetry != p || attempts.Load() != int32(i) {
					t.Fatal("automatic refresh displaced pending timer", err)
				}
				if err := a.applyConfig(from(t.Context(), "sync")); !errors.Is(err, errApplyDeferred) || a.applyRetry != p || attempts.Load() != int32(i) {
					t.Fatal("sync spent pending budget", err)
				}
				if err := a.runApply(t.Context(), nil, false, nil, 0, p); err == nil {
					t.Fatal("accepted a failed apply")
				}
			}
			if a.applyRetry != nil || attempts.Load() != maxApplyFailures || a.snapshot().Ready {
				t.Fatal("automatic application did not stop at the budget")
			}
			if err := a.runApply(t.Context(), nil, true, nil, 0, nil); err != nil || a.applyPaused != a.core.Control() || attempts.Load() != maxApplyFailures {
				t.Fatal("background routes reset the full-retry budget", err)
			}
			if !a.snapshot().ApplyPaused || a.snapshot().configProblem() == a.snapshot().ConfigError {
				t.Fatal("pause missing from persistent error")
			}
			for _, source := range []string{"sync", "wifi", "agent", "service install", "service available", "other"} {
				if err := a.applyConfig(from(t.Context(), source)); !errors.Is(err, errApplyDeferred) {
					t.Fatal(source, "falsely reported success", err)
				}
			}
			for range 10 {
				_ = a.applyTo(t.Context(), nil, false)
				_ = a.applyConfig(from(t.Context(), "sync"))
				a.applyMu.Lock()
				a.scheduleApplyRecovery(&applyRecovery{client: a.core.Control(), epoch: a.tunEpoch.Load()})
				a.applyMu.Unlock()
			}
			if a.applyRetry != nil || attempts.Load() != maxApplyFailures {
				t.Fatal("automatic source restarted the circuit")
			}
			if err := a.applyConfig(t.Context()); err != nil || !a.snapshot().Ready || attempts.Load() != maxApplyFailures+1 || a.applyPaused != nil || a.snapshot().ApplyPaused {
				t.Fatal("manual retry could not recover", err)
			}
		})
	}
}

func TestStaleApplyTimerDoesNotBlockRoutes(t *testing.T) {
	a, _ := startupApp(t, nil)
	p := &applyRecovery{epoch: a.tunEpoch.Load(), timer: time.AfterFunc(time.Hour, func() {})}
	defer p.timer.Stop()
	a.applyRetry = p
	a.tunEpoch.Add(1)
	if err := a.runApply(t.Context(), nil, false, nil, 0, p); err != nil || a.applyRetry != nil {
		t.Fatal("stale retry left a permanent route barrier", err)
	}
	next := &applyRecovery{epoch: a.tunEpoch.Load(), timer: time.AfterFunc(time.Hour, func() {})}
	defer next.timer.Stop()
	a.applyRetry = next
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_ = a.runApply(ctx, nil, false, nil, 0, p)
	if a.applyRetry != next {
		t.Fatal("retired a newer retry")
	}
}

func TestTakeoverRevisionsAtStoreCommit(t *testing.T) {
	a, _ := startupApp(t, nil)
	_, st, initial, err := a.settings.UpdateTakeover(func(s *config.Settings, _ config.RouteRevision) {
		s.SystemProxy.Enabled, s.Tun.Enabled = true, true
	})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate concurrent callers that have persisted their settings but
	// were preempted before dispatching any settingsChanged callbacks.
	if _, _, err := a.settings.Patch([]byte(`{"systemProxy":{"enabled":false}}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.settings.Replace(st); err != nil {
		t.Fatal(err)
	}
	check := func(tun, proxy uint64) {
		t.Helper()
		_, _, got, err := a.settings.UpdateTakeover(func(_ *config.Settings, rev config.RouteRevision) {
			if rev.Tun != initial.Tun+tun || rev.Proxy != initial.Proxy+proxy {
				t.Errorf("wrong stamp during finish: %v", rev)
			}
		})
		if err != nil || got.Tun != initial.Tun+tun || got.Proxy != initial.Proxy+proxy {
			t.Fatal(got, err)
		}
	}
	check(0, 2)
	if _, _, err := a.settings.RequestSystemProxy(true); err != nil {
		t.Fatal(err)
	}
	a.settings.NoteTunRetry()
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Notifications = false }); err != nil {
		t.Fatal(err)
	}
	check(1, 3)
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.SystemProxy.PAC = !s.SystemProxy.PAC; s.Tun.MTU = 1440 }); err != nil {
		t.Fatal(err)
	}
	check(2, 4)
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Clash.MixedPort++; s.Tun.RouteExcludeAddress = []string{"192.0.2.0/24"} }); err != nil {
		t.Fatal(err)
	}
	check(3, 5)
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.SystemProxy.Bypass = "example.org"; s.Clash.IPv6 = !s.Clash.IPv6 }); err != nil {
		t.Fatal(err)
	}
	check(4, 6)
}
