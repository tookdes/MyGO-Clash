package cloudsync

import (
	"context"
	"testing"
	"time"
)

func TestDeleteCollectionIsolatedByCategory(t *testing.T) {
	const usage, profile, held = "usage/old", "profiles/item/p", "dns"
	s := newServer(t, true)
	a, b := newDevice(t, s, "a", "", "ask"), newDevice(t, s, "b", "", "ask")
	now := time.Now().UTC()
	a.eng.Now = func() time.Time { return now }
	b.eng.Now = a.eng.Now
	for _, p := range []string{usage, profile, held} {
		a.src.set(p, "original")
	}
	a.sync(t)
	b.sync(t)
	b.eng.Wanted = func(p string) bool { return p != usage && p != held }
	a.src.del(usage)
	a.sync(t)
	usageSeq := a.eng.Current().Entries[usage].DeletedSeq
	a.src.del(profile)
	a.src.del(held) // same sequence, but not applied on b
	a.sync(t)
	profileSeq := a.eng.Current().Entries[profile].DeletedSeq
	now = now.Add(180 * 24 * time.Hour)
	a.sync(t)
	if !a.eng.Current().Entries[profile].Deleted {
		t.Fatal("offline device counted as a confirmation")
	}
	b.sync(t)
	if b.src.get(profile) != "" || !b.eng.Current().Entries[profile].Deleted {
		t.Fatal("must apply before acknowledging")
	}
	now = now.Add(2 * time.Hour)
	b.sync(t)
	a.sync(t)
	m := a.eng.Current()
	d := m.Devices["b"]
	if _, ok := m.Entries[profile]; ok || d.CategoryDeletes["profiles"] < profileSeq || d.DeletesThrough >= usageSeq {
		t.Fatalf("category collection or legacy watermark incorrect: %+v", m)
	}
	for _, p := range []string{usage, held} {
		if !m.Entries[p].Deleted || b.src.get(p) != "original" {
			t.Fatalf("unapplied deletion retired: %s", p)
		}
	}
	b.eng.Wanted = nil
	now = now.Add(2 * time.Hour)
	if r := b.sync(t); len(r.Pushed) != 0 || len(r.Pulled) != 2 {
		t.Fatalf("restored categories: %+v", r)
	}
	for _, p := range []string{usage, held} {
		if !b.eng.Current().Entries[p].Deleted || b.src.get(p) != "" {
			t.Fatalf("premature collection on resume: %s", p)
		}
	}
	now = now.Add(2 * time.Hour)
	b.sync(t)
	if len(b.eng.Current().Entries) != 0 {
		t.Fatal("fully acknowledged deletions were not retired")
	}
}

func TestCategoryAckLegacyFallback(t *testing.T) {
	now := time.Now().UTC()
	const p = "profiles/item/p"
	en := Entry{Deleted: true, DeletedSeq: 5, Modified: now.Add(-181 * 24 * time.Hour)}
	e := Engine{State: &State{DeviceID: "a", LastSeq: 8, Base: map[string]Entry{p: en}}}
	for _, tc := range []struct {
		peer Device
		keep bool
	}{
		{Device{}, true},
		{Device{DeletesThrough: 4}, true},
		{Device{DeletesThrough: 5}, false},
		{Device{CategoryDeletes: map[string]uint64{"stats": 8}}, true},
		{Device{CategoryDeletes: map[string]uint64{"profiles": 9}}, true},
		{Device{CategoryDeletes: map[string]uint64{"profiles": 5}}, false},
	} {
		m := Manifest{Seq: 9, Updated: now, Entries: map[string]Entry{p: en}, Devices: map[string]Device{"a": {}, "b": tc.peer}}
		e.acknowledgeDeletes(&m, nil, true)
		if _, exists := m.Entries[p]; exists != tc.keep {
			t.Fatalf("incorrect retirement for %+v", tc.peer)
		}
	}
}

type editAfterSnapshot struct {
	*memSource
	edited bool
}

func (s *editAfterSnapshot) Snapshot(ctx context.Context) (map[string]Item, error) {
	files, err := s.memSource.Snapshot(ctx)
	if !s.edited {
		s.edited = true
		s.set("file", "edited during sync")
	}
	return files, err
}

func TestPullChecksSnapshotBeforeApply(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		s := newServer(t, true)
		a, b := newDevice(t, s, "a", "", "ask"), newDevice(t, s, "b", "", "ask")
		a.src.set("file", "base")
		a.src.set("outbound", "first")
		a.sync(t)
		b.sync(t)
		b.src.set("outbound", "second")
		if deleted {
			a.src.del("file")
		} else {
			a.src.set("file", "remote edit")
		}
		a.sync(t)
		b.eng.Source = &editAfterSnapshot{memSource: b.src}
		if _, err := b.eng.Sync(t.Context()); err == nil || b.src.get("file") != "edited during sync" || b.eng.State.Base["file"].Hash != b.eng.Keys.Hash([]byte("base")) {
			t.Fatalf("local edit or baseline lost, error: %v", err)
		}
		if b.eng.State.Base["outbound"].Hash != b.eng.Keys.Hash([]byte("second")) {
			t.Fatal("verified outgoing commit did not advance its own baseline")
		}
		b.src.set("outbound", "third")
		if r := b.sync(t); len(r.Conflicts) != 1 || r.Conflicts[0].Path != "file" || len(r.Pushed) != 1 || r.Pushed[0] != "outbound" || len(r.Pulled) != 0 {
			t.Fatalf("retry did not reconcile concurrent edits: %+v", r)
		}
	}
}
