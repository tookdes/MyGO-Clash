package app

import (
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

func TestProfilePasteAndSubmit(t *testing.T) {
	v := ui.NewSignal("")
	var submissions []string
	tt := ui.NewTester(func() {
		ui.Row().Style(style.Width(280)).Children(func() {
			profileImportInput(v, func() { submissions = append(submissions, strings.TrimSpace(v.Peek())) })
		})
	}, 300, 200)
	defer tt.Close()
	if err := tt.Click(locales.ProfilesUrlPlaceholder()); err != nil {
		t.Fatal(err)
	}
	for i, text := range []string{
		"https://example.invalid/path?q=" + strings.Repeat("X", 180),
		"ss://example.invalid/1\nss://example.invalid/2",
		"proxies:\n  - name: demo\n    type: http",
	} {
		raw := strings.ReplaceAll(text, "\n", "\r\n")
		if i == 0 {
			raw = " \r\n" + raw + "\r\n "
		}
		tt.SetClipboard(raw)
		tt.Key(ui.Cmd, ui.KeyV)
		if v.Peek() != text || len(submissions) != i {
			t.Fatal("paste must preserve content without importing", v.Peek())
		}
		if r, ok := tt.Find(locales.ProfilesUrlPlaceholder()); !ok || (i == 0 && r.H > 38) || (i > 0 && r.H <= 34) {
			t.Fatalf("wrong field height for %q: %v", text, r)
		}
		tt.Key(0, ui.KeyEnter)
		if len(submissions) != i+1 || submissions[i] != text {
			t.Fatal("Enter should submit once", submissions)
		}
		tt.Key(ui.Cmd, ui.KeyZ)
		if v.Peek() != "" {
			t.Fatal("paste is not undoable", v.Peek())
		}
	}
}

func TestProfileDialogLayout(t *testing.T) {
	for _, lang := range []string{"zh-Hans", "de", "fr", "ru"} {
		t.Run(lang, func(t *testing.T) {
			for _, edit := range []bool{false, true} {
				m := newMainUI(nil)
				tt := ui.NewTester(m.profileDialog, 470, 560)
				tt.SetLocale(lang)
				if edit {
					m.openProfileDialog(&profiles.Profile{UID: "fixture", Type: "remote"})
				} else {
					m.openProfileDialog(nil)
				}
				tt.Frame()
				tt.Advance(time.Second)
				name, ok := tt.AccessByRole(ui.RoleTextField, locales.ProfilesName())
				desc, ok2 := tt.AccessByRole(ui.RoleTextField, locales.ProfilesDesc())
				url, ok3 := tt.AccessByRole(ui.RoleTextField, locales.ProfilesUrl())
				a, b, u := name.Bounds, desc.Bounds, url.Bounds
				if !ok || !ok2 || !ok3 || a.Y != b.Y || b.X+b.W > 470 || u.H > 35 || u.H <= 0 {
					t.Fatal(lang, a, b, u)
				}
				tt.Scroll(ui.Point{X: 200, Y: 320}, 0, -850)
				tt.Advance(time.Second)
				if r, ok := tt.Find(locales.CommonCancel()); !ok || r.Y+r.H > 560 {
					t.Fatal("inaccessible dialog actions", r)
				}
				// Close does not clear the process-wide tester locale. Other
				// tests can build their label tables before creating a Tester.
				tt.SetLocale("")
				tt.Close()
			}
		})
	}
}
