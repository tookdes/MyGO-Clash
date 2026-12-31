package app

import (
	"os"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

func TestSyncRetrySaveSameDevice(t *testing.T) {
	a, _ := newSyncTestApp(t)
	s := a.syncer
	id := s.state.DeviceID
	if err := os.Remove(s.statePath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.statePath(), 0700); err != nil {
		t.Fatal(err)
	}
	next := cloneState(s.state)
	next.DeviceID = "uncommitted"
	if err := s.commitLocked(next); err == nil || s.checkState() == nil {
		t.Fatal("write should fail")
	}
	if err := os.Remove(s.statePath()); err != nil {
		t.Fatal(err)
	}
	if err := s.checkState(); err != nil || s.state.DeviceID != id || newSyncer(a).state.DeviceID != id {
		t.Fatal("identity changed", err)
	}
}

func TestSyncKeepBothFrozen(t *testing.T) {
	a, _ := newSyncTestApp(t)
	p := profiles.Profile{UID: "Rtest", Name: "source", Type: profiles.TypeRemote, URL: "https://example.invalid/sub", Option: profiles.Option{UserAgent: "sensitive", UpdateInterval: 10}}
	if err := a.profiles.UpsertItem(&p, p.UID, []byte("local")); err != nil {
		t.Fatal(err)
	}
	p.Size = 0
	src := appSource{a: a}
	path, err := src.KeepBoth(t.Context(), itemPrefix+p.UID, canonical(itemFile{Meta: p, Content: []byte("remote")}), "peer")
	if err != nil {
		t.Fatal(err)
	}
	uid := strings.TrimPrefix(path, itemPrefix)
	cp, err := a.profiles.Get(uid)
	if err != nil || cp.Type != profiles.TypeLocal || cp.URL != "" || cp.Option.UserAgent != "" || cp.Option.UpdateInterval != 0 {
		t.Fatal(cp, err)
	}
	if err := src.Apply(t.Context(), map[string][]byte{itemPrefix + p.UID: canonical(itemFile{Meta: p, Content: []byte("updated")})}); err != nil {
		t.Fatal(err)
	}
	if got, err := a.profiles.Content(uid); err != nil || string(got) != "remote" {
		t.Fatal("copy changed", err)
	}
}
