package app

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

func TestProxyFetchOnlyPublishesConfirmedSelection(t *testing.T) {
	s := &proxiesPage{}
	s.ensure()
	view := func(name string) ProxiesView {
		return ProxiesView{Groups: []ProxyGroup{{Name: "g", Now: name}}}
	}
	calls := 0
	fetch := func() {
		if s.loadingSig.Peek() || s.refetch {
			t.Fatal("retry blocked")
		}
		calls++
		s.loadingSig.Set(true)
	}
	s.finishFetch(t.Context(), view("confirmed"), nil, fetch)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, old := range []context.Context{t.Context(), ctx} {
		s.loadingSig.Set(true)
		s.refetch = true
		s.finishFetch(old, view("stale"), old.Err(), fetch)
		if !s.loadingSig.Peek() || s.viewSig.Peek().Groups[0].Now != "confirmed" {
			t.Fatal("lost refresh or stale selection")
		}
	}
	s.loaded = homeKey{ready: true}
	s.finishFetch(t.Context(), view("unconfirmed"), errors.New("offline"), fetch)
	if calls != 2 || s.loaded.ready || s.loadingSig.Peek() || s.errSig.Peek() == "" || s.viewSig.Peek().Groups[0].Now != "confirmed" {
		t.Fatal("failed read replaced state or blocked retry")
	}
	s.finishFetch(t.Context(), view("new"), nil, fetch)
	if s.errSig.Peek() != "" || s.viewSig.Peek().Groups[0].Now != "new" {
		t.Fatal("missing confirmation")
	}
}

func TestPanelProfileLabelsBindDistinctUIDs(t *testing.T) {
	pv := ProfilesView{Items: []profiles.Profile{{UID: "a", Name: "Test"}, {UID: "b", Name: "Test"}, {UID: "c", Name: "Test (2)"}}}
	labels, ids, current := panelProfiles(pv, "b")
	if len(ids) != 3 || labels[2] != "Test (2)" || current != labels[1] {
		t.Fatal(labels, ids, current)
	}
	for i, it := range pv.Items {
		if ids[labels[i]] != it.UID {
			t.Fatal(labels, ids)
		}
	}
}

func TestTrayClickArbitration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c trayClick
		queue := make(chan func(), 2)
		singles, doubles := 0, 0
		press := func(d time.Duration) {
			c.press(d, func() { singles++ }, func() { doubles++ }, func(fn func()) { queue <- fn })
		}
		press(time.Second)
		press(time.Second)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if singles != 0 || doubles != 1 || len(queue) != 0 {
			t.Fatal("double click also triggered single")
		}
		press(time.Second)
		stale := <-queue
		press(time.Second)
		stale()
		if singles != 0 || doubles != 2 {
			t.Fatal("invalidated callback ran")
		}
		press(time.Second)
		(<-queue)()
		if singles != 1 || c.timer != nil {
			t.Fatal("lost single click")
		}
		press(0)
		if singles != 2 {
			t.Fatal("non-Windows action delayed")
		}
	})
}

func TestRuleDraftAddresses(t *testing.T) {
	for target, want := range map[string][2]string{
		"[2606:4700:4700::1111]:443":  {"IP-CIDR6", "2606:4700:4700::1111/128"},
		"https://[2001:db8::2]/a":     {"IP-CIDR6", "2001:db8::2/128"},
		"fe80::1%eth0":                {"IP-CIDR6", "fe80::1/128"},
		"::ffff:1.2.3.4":              {"IP-CIDR", "1.2.3.4/32"},
		"[::ffff:1.2.3.4]:80":         {"IP-CIDR", "1.2.3.4/32"},
		"127.0.0.1:53":                {"IP-CIDR", "127.0.0.1/32"},
		"https://example.com:443?q=a": {"DOMAIN-SUFFIX", "example.com"},
	} {
		if got := draftOf(target); got != want {
			t.Errorf("%s: got %v, want %v", target, got, want)
		}
	}
}

func TestPausedLogHistoryIsBoundedAndResumes(t *testing.T) {
	s := &logsPage{}
	s.appendEvents(coreapi.LogEvent{Payload: "old"})
	s.togglePause()
	s.appendEvents(coreapi.LogEvent{Payload: "during"})
	if len(s.logsSig.Peek()) != 1 {
		t.Fatal("pause did not freeze")
	}
	s.togglePause()
	if logs := s.logsSig.Peek(); len(logs) != 2 || logs[1].ev.Payload != "during" {
		t.Fatal("missing paused events")
	}
	s.appendEvents(make([]coreapi.LogEvent, logsMax)...)
	base := &s.logs[0]
	s.togglePause()
	s.appendEvents(make([]coreapi.LogEvent, logsMax+1)...)
	if allocs := testing.AllocsPerRun(20, func() {
		s.appendEvents(coreapi.LogEvent{Payload: "latest"})
	}); allocs != 0 {
		t.Fatalf("steady paused overflow: %v allocations", allocs)
	}
	if s.logsSig.Peek()[logsMax-1].ev.Payload != "" {
		t.Fatal("frozen slice alias")
	}
	s.togglePause()
	if logs := s.logsSig.Peek(); len(logs) != logsMax || &logs[0] != base || logs[logsMax-1].ev.Payload != "latest" || logs[0].seq+logsMax-1 != logs[logsMax-1].seq {
		t.Fatal("history bounds, ordering or reuse")
	}
	s.togglePause()
	s.release()
	if s.logsSig.Peek() != nil || s.paused.Peek() {
		t.Fatal("released page retained paused state")
	}
}
