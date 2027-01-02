package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/paths"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
)

func proxySwitchApp(t *testing.T, set func(sysproxy.Proxy) error) *App {
	t.Helper()
	dir := t.TempDir()
	store, err := config.Load(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = store.Update(func(s *config.Settings) { s.Language = "en"; s.Notifications = false }); err != nil {
		t.Fatal(err)
	}
	a := &App{ctx: t.Context(), ready: make(chan struct{}), dirs: paths.Dirs{Data: dir}, settings: store, syncer: &syncer{}, setSysProxy: set}
	close(a.ready)
	return a
}

func TestObserveExternalProxyWithoutRetaking(t *testing.T) {
	calls := 0
	a := proxySwitchApp(t, func(p sysproxy.Proxy) error { calls++; return nil })
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.SystemProxy.Guard = false }); err != nil {
		t.Fatal(err)
	}
	a.updateState(func(s *AppState) { s.Ready = true })
	a.setSystemProxy("quick panel", true)
	a.observeSystemProxy(func() (sysproxy.Proxy, error) { return sysproxy.Proxy{}, errors.New("busy") })
	if !a.snapshot().SystemProxy {
		t.Fatal("read error cleared confirmed state")
	}
	a.observeSystemProxy(func() (sysproxy.Proxy, error) {
		return sysproxy.Proxy{Enabled: true, Host: "external", Port: 8080}, nil
	})
	if a.snapshot().SystemProxy || !a.settings.Get().SystemProxy.Enabled {
		t.Fatal("external change not reflected")
	}
	if err := a.applySystemProxy(a.settings.Get()); err != nil || calls != 1 {
		t.Fatal("reasserted without permission", err)
	}
	a.toggleSystemProxy("tray")
	if !a.snapshot().SystemProxy || calls != 2 {
		t.Fatal("explicit takeover ignored")
	}
}

func TestFailedProxyPortChangeRestoresOriginalNetwork(t *testing.T) {
	var restore int
	a := proxySwitchApp(t, func(p sysproxy.Proxy) error {
		if p.Enabled && p.Port == 8000 {
			return errors.New("refused")
		}
		if !p.Enabled {
			restore++
		}
		return nil
	})
	a.setSystemProxy("quick panel", true)
	_, st, err := a.settings.Update(func(s *config.Settings) { s.Clash.MixedPort = 8000 })
	if err != nil {
		t.Fatal(err)
	}
	if err = a.applySystemProxy(st); err == nil || restore != 1 || a.snapshot().SystemProxy || a.snapshot().SystemProxyError == "" {
		t.Fatal("OS still using retired listener", restore, err)
	}
}

func TestOfflineProxyRecoveryAndLateCrash(t *testing.T) {
	var on, off int
	a := proxySwitchApp(t, func(p sysproxy.Proxy) error {
		if p.Enabled {
			on++
		} else {
			off++
		}
		return nil
	})
	a.setSystemProxy("quick panel", true)
	a.suspendProxyIfOffline()
	if !a.settings.Get().SystemProxy.Enabled || a.snapshot().SystemProxy || off != 1 {
		t.Fatal("did not restore while preserving intent")
	}
	a.updateState(func(s *AppState) { s.Ready = true })
	if err := a.applySystemProxy(a.settings.Get()); err != nil {
		t.Fatal(err)
	}
	a.suspendProxyIfOffline()
	if !a.snapshot().SystemProxy || off != 1 || on != 2 {
		t.Fatal("stale crash disconnected a ready session")
	}
}

func TestProxyRestoreRetryWhileOffline(t *testing.T) {
	for _, scenario := range []string{"offline", "saved off", "reconnected", "shutdown", "startup"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				off := 0
				a := proxySwitchApp(t, func(p sysproxy.Proxy) error {
					if !p.Enabled {
						off++
						if off <= 2 {
							return errors.New("busy")
						}
					}
					return nil
				})
				if scenario == "startup" {
					a.proxyLease = &sysproxy.Lease{} // only the injected setter runs
					a.clearStaleProxy(a.settings.Get())
				} else {
					a.setSystemProxy("quick panel", true)
					if scenario == "saved off" {
						a.updateState(func(s *AppState) { s.Ready = true })
						a.setSystemProxy("quick panel", false)
					} else {
						a.suspendProxyIfOffline()
					}
				}
				// Fake time orders timers, not unsynchronized reads by the
				// test before the next callback. Snapshot under the writer lock.
				state := func() (int, bool) {
					a.sysproxyMu.Lock()
					defer a.sysproxyMu.Unlock()
					return off, a.proxyPending
				}
				if count, _ := state(); count != 1 || a.snapshot().SystemProxyError == "" {
					t.Fatal("missing initial restore error", count)
				}
				time.Sleep(1500 * time.Millisecond)
				synctest.Wait()
				if count, pending := state(); count != 2 || !pending {
					t.Fatalf("expected one automatic retry, got %d restores", count)
				}
				switch scenario {
				case "reconnected":
					a.updateState(func(s *AppState) { s.Ready = true })
					if err := a.applySystemProxy(a.settings.Get()); err != nil {
						t.Fatal(err)
					}
				case "shutdown":
					a.releaseSystem()
				}
				time.Sleep(5 * time.Minute)
				synctest.Wait()
				count, pending := state()
				if scenario == "reconnected" {
					if count != 2 || !a.snapshot().SystemProxy || pending {
						t.Fatal("stale retry disconnected new session", count)
					}
					return
				}
				if count != 3 || pending {
					t.Fatal("restore was lost or repeated", count)
				}
				if scenario != "shutdown" && (a.snapshot().SystemProxy || a.snapshot().SystemProxyError != "") {
					t.Fatal("stale state after recovery")
				}
				if a.settings.Get().SystemProxy.Enabled != (scenario != "saved off" && scenario != "startup") {
					t.Fatal("changed preference while recovering")
				}
			})
		})
	}
}

func TestReleaseSystemRetriesPendingRestore(t *testing.T) {
	var off int
	a := proxySwitchApp(t, func(p sysproxy.Proxy) error {
		if !p.Enabled {
			off++
			if off == 1 {
				return errors.New("busy")
			}
		}
		return nil
	})
	a.setSystemProxy("quick panel", true)
	a.releaseSystem()
	a.releaseSystem()
	a.releaseSystem()
	if off != 2 || a.proxyPending {
		t.Fatalf("restores=%d pending=%v", off, a.proxyPending)
	}
}

func TestDisableProxyFailurePreservesStateAndRetries(t *testing.T) {
	for _, via := range []string{"quick panel", "tray", "window", "agent"} {
		t.Run(via, func(t *testing.T) {
			var off int
			a := proxySwitchApp(t, func(p sysproxy.Proxy) error {
				if !p.Enabled {
					off++
					if off == 1 {
						return errors.New("refused")
					}
				}
				return nil
			})
			a.setSystemProxy("quick panel", true)
			a.setSystemProxy("quick panel", false)
			if s := a.snapshot(); !s.SystemProxy || s.SystemProxyError == "" || a.settings.Get().SystemProxy.Enabled {
				t.Errorf("lost confirmed state after failed disable: %+v", s)
			}
			switch via {
			case "tray":
				a.toggleSystemProxy("tray")
			case "window":
				if _, err := (SettingsService{a}).Patch(t.Context(), patchPath("systemProxy.enabled", false)); err != nil {
					t.Fatal(err)
				}
			case "agent":
				if _, err := ctlSysProxy(context.Background(), a, []byte(`{"on":false}`)); err != nil {
					t.Fatal(err)
				}
			default:
				a.setSystemProxy(via, false)
			}
			if s := a.snapshot(); off != 2 || s.SystemProxy || s.SystemProxyError != "" || a.settings.Get().SystemProxy.Enabled {
				t.Fatalf("disable attempts=%d, state=%+v", off, s)
			}
		})
	}
}
