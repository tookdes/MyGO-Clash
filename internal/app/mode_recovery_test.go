package app

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
)

// All requests go to startupApp's private test socket.
func modeApp(t *testing.T, applyMode string, patch http.HandlerFunc, read http.HandlerFunc) *App {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"mixedPort":7897,"tunEnabled":false,"mode":%q}`, applyMode)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
	mux.HandleFunc("PATCH "+coreapi.PathGeneral, patch)
	if read != nil {
		mux.HandleFunc("GET /configs", read)
	}
	a, l := startupApp(t, mux)
	if err := a.core.Start(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRejectedModeCanBeRetried(t *testing.T) {
	for _, entry := range []string{"window", "tray", "quick panel", "control"} {
		t.Run(entry, func(t *testing.T) {
			var calls atomic.Int32
			a := modeApp(t, "rule", func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) == 1 {
					http.Error(w, "rejected", 400)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}, nil)
			ctx := t.Context()
			if err := (Core{a}).SetMode(ctx, "global"); err == nil {
				t.Fatal("rejection not reported")
			}
			if a.settings.Get().Clash.Mode != "global" || a.snapshot().Mode != "rule" {
				t.Fatal("lost preference or running mode")
			}
			v, err := (Proxies{a}).View(ctx)
			if err != nil || v.Mode != "rule" {
				t.Errorf("wrong running view after rejection: mode=%q err=%v", v.Mode, err)
			}
			switch entry {
			case "window":
				err = (Core{a}).SetMode(ctx, "global")
			case "control":
				_, err = ctlMode(ctx, a, []byte(`{"mode":"global"}`))
			default:
				a.setMode(entry, "global")
			}
			if err != nil || calls.Load() != 2 || a.snapshot().Mode != "global" {
				t.Fatalf("retry: %d requests, mode=%q, err=%v", calls.Load(), a.snapshot().Mode, err)
			}
			if err := (Core{a}).SetMode(ctx, "global"); err != nil || calls.Load() != 2 {
				t.Fatal("resent confirmed mode", err)
			}
		})
	}
}

func TestModeReadbackAfterLostReply(t *testing.T) {
	var reads atomic.Int32
	a := modeApp(t, "direct", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream failed after applying", 502)
	}, func(w http.ResponseWriter, _ *http.Request) {
		reads.Add(1)
		fmt.Fprint(w, `{"mode":"global"}`)
	})
	if got := a.snapshot().Mode; got != "direct" {
		t.Errorf("apply reported direct, got %q", got)
	}
	if err := (Core{a}).SetMode(t.Context(), "global"); err != nil || a.snapshot().Mode != "global" || reads.Load() != 1 {
		t.Fatalf("lost reply not reconciled: %v %q reads=%d", err, a.snapshot().Mode, reads.Load())
	}
}

func TestAmbiguousModeFailureNeverAssumesSuccess(t *testing.T) {
	for _, tc := range []struct{ response, want string }{
		{`{"mode":"direct"}`, "direct"}, {`{"mode":"unknown"}`, "rule"}, {`{`, "rule"},
	} {
		a := modeApp(t, "rule", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "uncertain result", http.StatusBadGateway)
		}, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, tc.response) })
		if err := (Core{a}).SetMode(t.Context(), "global"); err == nil || a.snapshot().Mode != tc.want {
			t.Errorf("readback %s: mode=%q err=%v", tc.response, a.snapshot().Mode, err)
		}
	}
}

func TestOfflineModeRequest(t *testing.T) {
	a := newDashTestApp(t)
	a.core = &coremgr.Manager{}
	if _, err := ctlMode(t.Context(), a, []byte(`{"mode":"global"}`)); !errors.Is(err, coremgr.ErrNotRunning) || a.settings.Get().Clash.Mode != "rule" {
		t.Fatal("offline control request should not change next start", err)
	}
	if err := (Core{a}).SetMode(t.Context(), "global"); err != nil || a.settings.Get().Clash.Mode != "global" || a.snapshot().Ready {
		t.Fatal("offline UI must still edit the preference", err)
	}
	if err := (Core{a}).SetMode(t.Context(), "invalid"); err == nil || a.settings.Get().Clash.Mode != "global" {
		t.Fatal("invalid mode silently reset preference", err)
	}
}

func TestModeRetryAfterUnreadableResponse(t *testing.T) {
	var calls atomic.Int32
	a := modeApp(t, "rule", func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "response lost", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "cannot read back", http.StatusServiceUnavailable)
	})
	ctx := t.Context()
	if _, err := ctlMode(ctx, a, []byte(`{"mode":"direct"}`)); err == nil || a.snapshot().Mode != "rule" {
		t.Fatal("lost confirmation must not bypass rules on screen", err)
	}
	result, err := ctlMode(ctx, a, []byte(`{"mode":"direct"}`))
	if err != nil || result.(map[string]string)["mode"] != "direct" || calls.Load() != 2 {
		t.Fatal("retry did not confirm direct mode", result, err)
	}
	v, err := (Proxies{a}).View(ctx)
	if err != nil || v.Mode != "direct" || exitOf(v).Node != "DIRECT" {
		t.Fatal("exit disagrees with confirmed mode", v.Mode, err)
	}
}

func TestEnvCommandUsesConfirmedPort(t *testing.T) {
	a := newDashTestApp(t)
	a.updateState(func(s *AppState) { s.Ready = true; s.MixedPort = 8123 })
	if cmd := (AppService{a}).EnvCommand(); !strings.Contains(cmd, ":8123") || strings.Contains(cmd, ":7897") {
		t.Fatalf("stale command %q", cmd)
	}
}

// Render the real mode controls. Compare each theme with its own reference,
// without depending on machine fonts, pixel coordinates or translated text.
func TestRunningModeControls(t *testing.T) {
	for _, dark := range []bool{false, true} {
		render := func(saved, actual string, ready bool) []byte {
			m := &mainUI{st: config.Defaults(), state: AppState{Mode: actual, Ready: ready}}
			m.st.Clash.Mode = saved
			m.pal = mainPalette(dark, false, "", "")
			m.ensure()
			tt := ui.NewTesterWith(func() {
				ui.Current().SetTheme(m.pal.Theme)
				ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(12), style.Background(m.pal.Background)).Children(func() {
					m.modeSwitch()
					m.modeTile(ui.Column().Style(style.Height(180), style.Width(style.Fill)))
				})
			}, 320, 246, ui.TesterOptions{ReduceMotion: true})
			defer tt.Close()
			tt.Frame()
			return bytes.Clone(tt.Image().Pix)
		}
		rule, global := render("rule", "rule", true), render("global", "global", true)
		if bytes.Equal(rule, global) {
			t.Fatal("controls did not distinguish modes")
		}
		if !bytes.Equal(render("global", "rule", true), rule) {
			t.Errorf("dark=%t: running view incorrectly selected saved mode", dark)
		}
		if !bytes.Equal(render("global", "rule", false), global) {
			t.Errorf("dark=%t: offline preferences not editable", dark)
		}
	}
}
