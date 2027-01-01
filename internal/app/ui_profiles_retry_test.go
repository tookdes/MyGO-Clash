package app

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/i18n"
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/mygo-clash/mygo-clash/internal/app/locales"
)

func TestProfilesPausedRetryButton(t *testing.T) {
	for _, theme := range []string{"light", "dark"} {
		t.Run(theme, func(t *testing.T) {
			a := newDashTestApp(t)
			m := &mainUI{a: a, page: "profiles"}
			m.st = a.settings.Get()
			m.st.Theme = theme
			m.st.UI.OnboardingSeen = true
			m.state.ApplyPaused = true
			m.state.ConfigError = "DNS UDP: address already in use"
			dark := theme == "dark"
			dir := os.Getenv("MYGO_RETRY_SHOTS")
			if dir != "" {
				i18n.SetLocaleFunc(func() string { return "zh-Hans" })
			}
			tt := ui.NewTester(func() {
				c := ui.Current()
				m.frame++
				m.pal = mainPalette(dark, false, "", "")
				m.ensure()
				c.SetTheme(m.pal.Theme)
				ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Background(m.cBg)).Children(func() { m.profilesView() })
			}, 900, 380)
			defer tt.Close()
			tt.SetDark(dark)
			tt.Frame()
			tt.Advance(time.Second)
			if dir != "" {
				f, err := os.Create(filepath.Join(dir, theme+".png"))
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if err := png.Encode(f, tt.Image()); err != nil {
					t.Fatal(err)
				}
			}
			if r, ok := tt.Find(locales.ProfilesRetry()); !ok || r.W <= 0 || r.X+r.W > 900 || r.Y+r.H > 380 {
				t.Fatal("paused configuration has no reachable retry action", r)
			}
		})
	}
}
