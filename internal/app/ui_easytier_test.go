package app

import (
	"slices"
	"testing"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestEasyTierModeEditors(t *testing.T) {
	for _, mode := range []string{"system", "embedded"} {
		t.Run(mode, func(t *testing.T) {
			m := &mainUI{page: "easytier"}
			m.st.EasyTier = config.EasyTier{Mode: mode, Active: "home", Profiles: []config.EasyTierProfile{{ID: "home", Name: "Home"}}}
			tt := ui.NewTester(func() {
				m.frame++
				m.pal = mainPalette(false, false, "", "")
				ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(m.easytierView)
			}, 900, 700)
			tt.Frame()
			if tt.HasText(m.T("et.profile")) != (mode == "embedded") || tt.HasText(m.T("et.interface")) != (mode == "system") {
				t.Fatal("expected mutually exclusive embedded and system controls")
			}
		})
	}
}

func TestEasyTierDraftIsolation(t *testing.T) {
	original := config.EasyTier{Mode: "embedded", Active: "home", Profiles: []config.EasyTierProfile{
		{ID: "home", Name: "Home"},
	}}
	s := easyTierPage{secret: ui.NewSignal("pending"), version: ui.NewSignal(0), invalid: ui.NewSignal(1)}
	s.reset(original)
	if s.secret.Peek() != "" || s.invalid.Peek() != 0 {
		t.Fatal("reset retained transient form data")
	}
	s.active().Name = "Edited"
	s.add()
	if s.active() == nil || s.active().ID == "home" || !s.active().DHCP {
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

func TestEasyTierForwardEditor(t *testing.T) {
	text := "out TCP 8080 10.0.0.2:80\r\n\nin udp 8080 127.0.0.1:53"
	want := []coreapi.EasyTierForward{
		{Protocol: "tcp", ListenPort: 8080, Target: "10.0.0.2:80"},
		{Inbound: true, Protocol: "udp", ListenPort: 8080, Target: "127.0.0.1:53"},
	}
	for _, input := range []string{text, etForwardText(want)} {
		if got, line := etParseForwards(input); line != 0 || !slices.Equal(want, got) {
			t.Fatalf("%q: got %+v at line %d", input, got, line)
		}
	}
	for _, bad := range []string{
		"in tcp 22 10.0.0.2:22", "out tcp 22 127.0.0.1:22", "out tcp 8080 10.0.0.3:80",
		"out udp 65536 10.0.0.2:80", "out udp 0 10.0.0.2:80", "in tcp 80 127.0.0.1:0",
		"in tcp 80", "out icmp 22 10.0.0.2:22", "both tcp 22 10.0.0.2:22",
	} {
		if got, line := etParseForwards(text + "\n" + bad); line != 4 || got != nil {
			t.Fatalf("%q: expected rejection on line 4, got %+v at line %d", bad, got, line)
		}
	}
}
