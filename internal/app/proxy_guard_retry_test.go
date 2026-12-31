package app

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
)

func TestProxyGuardRechecksSavedIntent(t *testing.T) {
	writes := 0
	a := proxySwitchApp(t, func(sysproxy.Proxy) error { writes++; return nil })
	set := func(enabled, guard bool) {
		t.Helper()
		_, _, err := a.settings.Update(func(s *config.Settings) {
			s.SystemProxy.Enabled, s.SystemProxy.Guard, s.SystemProxy.PAC = enabled, guard, false
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	set(true, true)
	want := sysproxy.Proxy{Enabled: true, Host: a.settings.Get().SystemProxy.Host, Port: 7897}
	if err := a.repairSystemProxy(want); err != nil || writes != 1 {
		t.Fatal(err, writes)
	}
	check := func() {
		t.Helper()
		if err := a.repairSystemProxy(want); !errors.Is(err, context.Canceled) || writes != 1 {
			t.Fatal("stale repair", err, writes)
		}
	}
	set(false, true)
	check()
	set(true, false)
	check()
	set(true, true)
	a.mu.Lock()
	a.released = true
	a.mu.Unlock()
	check()
}

func TestProxyExitRestoreBudget(t *testing.T) {
	for _, scenario := range []string{"transient", "persistent", "slow"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				busy := errors.New("busy")
				a := proxySwitchApp(t, func(p sysproxy.Proxy) error {
					if p.Enabled {
						t.Fatal("unexpected takeover")
					}
					calls++
					if scenario == "slow" {
						time.Sleep(2 * time.Second)
					}
					if scenario == "transient" && calls == 2 {
						return nil
					}
					return busy
				})
				err := a.restoreProxyOnExit()
				time.Sleep(time.Minute)
				synctest.Wait()
				want := map[string]int{"transient": 2, "persistent": 3, "slow": 1}[scenario]
				if calls != want || (err == nil) != (scenario == "transient") {
					t.Fatal(calls, err)
				}
			})
		})
	}
}
