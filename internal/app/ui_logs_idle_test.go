package app

import (
	"testing"

	"github.com/egoist/mygo/ui"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestLogListIdle(t *testing.T) {
	m := &mainUI{}
	s := &m.logs
	s.users = 1 // machine sheet still reading history
	s.appendEvents(make([]coreapi.LogEvent, logsMax-1)...)
	s.appendEvents(coreapi.LogEvent{Payload: "latest"})
	mount := func() *ui.Tester {
		view := ui.NewTester(func() {
			shown := ui.NewMemoFunc(s.logsSig.Get, nil)
			m.logLines(shown, func(l string) string { return l })
		}, 320, 180)
		view.Frame()
		return view
	}
	old := mount()
	first := s.listEl
	current := mount()
	second := s.listEl
	old.Close()
	if first == nil || second == nil || first == second || s.listEl != second {
		t.Error("retiring list lost the replacement follow target")
	}
	current.Close()
	if s.listEl != nil {
		t.Error("disposed list still targeted by follow button")
	}
	if logs := s.logsSig.Peek(); s.users != 1 || len(logs) != logsMax || logs[logsMax-1].ev.Payload != "latest" {
		t.Error("list disposal disrupted shared history")
	}
}
