package app

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
)

func TestProxyGuardRecoversFailedEnable(t *testing.T) {
	for _, scenario := range []string{"retry", "off", "guard off", "shutdown", "offline", "old restore"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var enables, restores int
				a := proxySwitchApp(t, func(p sysproxy.Proxy) error {
					if !p.Enabled {
						restores++
						if scenario == "old restore" && restores == 1 {
							return errors.New("restore busy")
						}
						return nil
					}
					enables++
					if enables == 1 {
						return errors.New("write busy")
					}
					return nil
				})
				a.proxyLease = &sysproxy.Lease{} // all writes use the injected setter
				if scenario == "old restore" {
					a.clearStaleProxy(a.settings.Get())
				}
				a.updateState(func(s *AppState) { s.Ready, s.MixedPort = true, 7897 })
				_, st, err := a.settings.Update(func(s *config.Settings) { s.SystemProxy.Enabled, s.SystemProxy.Guard = true, true })
				if err != nil || a.applySystemProxy(st) == nil {
					t.Fatal("expected a failed initial write", err)
				}
				a.sysproxyMu.Lock()
				initial := enables
				a.sysproxyMu.Unlock()
				if initial != 1 {
					t.Fatal("unexpected initial writes", initial)
				}
				switch scenario {
				case "off":
					a.setSystemProxy("tray", false)
				case "guard off":
					_, err = a.updateSettings(t.Context(), func(s *config.Settings) { s.SystemProxy.Guard = false })
				case "shutdown":
					a.releaseSystem()
				case "offline":
					a.updateState(func(s *AppState) { s.Ready = false })
					a.suspendProxyIfOffline()
				}
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				a.sysproxyMu.Lock()
				defer a.sysproxyMu.Unlock()
				if scenario == "retry" || scenario == "old restore" {
					s := a.snapshot()
					if enables != 2 || !s.SystemProxy || s.SystemProxyError != "" || a.proxyPending || (scenario == "old restore" && restores != 1) {
						t.Fatalf("enables=%d restores=%d active=%v pending=%v error=%q", enables, restores, s.SystemProxy, a.proxyPending, s.SystemProxyError)
					}
				} else if enables != 1 || a.snapshot().SystemProxy {
					t.Fatal("stale recovery took over the system proxy", enables)
				}
			})
		})
	}
}

func TestProxyGuardRestoresObservedState(t *testing.T) {
	var writes int
	a := proxySwitchApp(t, func(sysproxy.Proxy) error { writes++; return nil })
	_, st, err := a.settings.Update(func(s *config.Settings) { s.SystemProxy.Enabled, s.SystemProxy.Guard = true, true })
	if err != nil || a.applySystemProxy(st) != nil {
		t.Fatal(err)
	}
	want := a.lastSysSpec.want
	a.updateState(func(s *AppState) { s.SystemProxy = false })
	if err := a.repairSystemProxy(want); err != nil || writes != 2 || !a.snapshot().SystemProxy {
		t.Fatal("verified repair left the UI off", err, writes)
	}
}

func TestProxyGuardIsLocal(t *testing.T) {
	st := config.Defaults()
	sp := syncable(st)["systemProxy"].(map[string]any)
	remote := map[string]any{"Guard": false, "GuardInterval": 600, "host": "localhost"}
	stripDeviceSettings(map[string]any{"SystemProxy": remote})
	if sp["guard"] != nil || sp["guardInterval"] != nil || len(remote) != 1 || remote["host"] == nil {
		t.Fatal("another device could replace local proxy protection")
	}
}
