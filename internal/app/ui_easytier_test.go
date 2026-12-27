package app

import (
	"testing"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/mygo-clash/mygo-clash/internal/config"
)

func TestEasyTierModeEditors(t *testing.T) {
	for _, mode := range []string{"system", "external"} {
		t.Run(mode, func(t *testing.T) {
			m := &mainUI{page: "easytier"}
			m.st.EasyTier = config.EasyTier{Mode: mode, Active: "home", Profiles: []config.EasyTierProfile{{ID: "home", Name: "Home"}}}
			tt := ui.NewTester(func() {
				m.frame++
				m.pal = mainPalette(false, false, "", "")
				ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(m.easytierView)
			}, 900, 700)
			tt.Frame()
			if tt.HasText(m.T("et.profile")) != (mode == "external") || tt.HasText(m.T("et.interface")) != (mode == "system") {
				t.Fatal("expected mutually exclusive external and system controls")
			}
		})
	}
}

func TestEasyTierDraftIsolation(t *testing.T) {
	original := config.EasyTier{Mode: "external", Active: "home", Profiles: []config.EasyTierProfile{
		{ID: "home", Name: "Home", ConfigTOML: "hostname = \"x\"\n"},
	}}
	s := easyTierPage{secret: ui.NewSignal("pending"), version: ui.NewSignal(0), invalid: ui.NewSignal(1)}
	s.reset(original)
	if s.secret.Peek() != "" || s.invalid.Peek() != 0 {
		t.Fatal("reset retained transient form data")
	}
	s.active().Name = "Edited"
	s.add()
	if s.active() == nil || s.active().ID == "home" {
		t.Fatal("new profile was not independently selected")
	}
	s.remove()
	if s.active().Name != "Edited" || original.Profiles[0].Name != "Home" {
		t.Fatal("editing a draft mutated saved settings or lost draft changes")
	}
	s.remove()
	if s.active() != nil || s.draft.Mode != "off" || s.draft.Active != "" {
		t.Fatal("deleting the last profile left an active network")
	}
}
