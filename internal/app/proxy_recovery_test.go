package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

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
