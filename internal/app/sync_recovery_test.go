package app

import (
	"os"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/config"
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

func TestSyncKeepBothAfterUnsavedState(t *testing.T) {
	a, _ := newSyncTestApp(t)
	b, _ := newSyncTestApp(t)
	if _, _, err := b.settings.Update(func(st *config.Settings) { st.Sync.URL = a.settings.Get().Sync.URL }); err != nil {
		t.Fatal(err)
	}
	keys, err := a.syncer.keys()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.syncer.keepKeys(keys); err != nil {
		t.Fatal(err)
	}
	p := profiles.Profile{UID: "Rboth", Name: "demo", Type: profiles.TypeRemote, URL: "https://example.invalid/sub", Updated: 10}
	set := func(d *App, content string) {
		t.Helper()
		if err := d.profiles.UpsertItem(&p, p.UID, syncSubscription(content)); err != nil {
			t.Fatal(err)
		}
	}
	run := func(d *App) cloudsync.Report {
		t.Helper()
		r, err := d.syncer.run(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	set(a, "base")
	set(b, "base")
	run(a)
	run(b)
	set(a, "their version")
	run(a)
	set(b, "my version")
	if r := run(b); len(r.Conflicts) != 1 {
		t.Fatalf("expected one conflict: %+v", r)
	}
	path := itemPrefix + p.UID
	next := cloneState(b.syncer.state)
	if err := next.Resolve(path, cloudsync.KeepBoth); err != nil {
		t.Fatal(err)
	}
	if err := b.syncer.commitLocked(next); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after the profile commit, before the engine can
	// save the copy path or publish the new manifest.
	remote, err := (appSource{a: a}).Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	copyPath, err := (appSource{a: b}).KeepBoth(t.Context(), path, remote[path].Data, "peer")
	if err != nil {
		t.Fatal(err)
	}
	b.syncer = newSyncer(b)
	if r := run(b); len(r.Copies) != 1 || r.Copies[0] != copyPath || len(r.Conflicts) != 0 {
		t.Fatalf("did not reuse frozen copy: %+v", r)
	}
	run(a)
	for _, d := range []*App{a, b} {
		if data, err := d.profiles.Content(p.UID); err != nil || string(data) != string(syncSubscription("my version")) {
			t.Fatal("lost original", err)
		}
		if data, err := d.profiles.Content(strings.TrimPrefix(copyPath, itemPrefix)); err != nil || string(data) != string(syncSubscription("their version")) {
			t.Fatal("lost conflict copy", err)
		}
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
	if retry, err := src.KeepBoth(t.Context(), itemPrefix+p.UID, canonical(itemFile{Meta: p, Content: []byte("remote")}), "renamed peer"); err != nil || retry != path {
		t.Fatal("retry created another copy", retry, err)
	}
	cp, err := a.profiles.Get(uid)
	if err != nil || cp.Type != profiles.TypeLocal || cp.URL != "" || cp.Option.UserAgent != "" || cp.Option.UpdateInterval != 0 {
		t.Fatal(cp, err)
	}
	if err := src.Apply(t.Context(), map[string][]byte{itemPrefix + p.UID: canonical(itemFile{Meta: p, Content: syncSubscription("updated")})}); err != nil {
		t.Fatal(err)
	}
	if got, err := a.profiles.Content(uid); err != nil || string(got) != "remote" {
		t.Fatal("copy changed", err)
	}
	if err := a.profiles.UpsertItem(&cp, uid, []byte("edited")); err != nil {
		t.Fatal(err)
	}
	if _, err := src.KeepBoth(t.Context(), itemPrefix+p.UID, canonical(itemFile{Meta: p, Content: []byte("remote")}), "peer"); err == nil {
		t.Fatal("accepted an edited copy as the original")
	}
	if got, err := a.profiles.Content(uid); err != nil || string(got) != "edited" {
		t.Fatal("retry overwrote an edit", err)
	}
}
