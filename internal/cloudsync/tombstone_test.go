package cloudsync

import (
	"testing"
	"time"
)

func TestDeleteCollectionRequiresAppliedBase(t *testing.T) {
	for _, mode := range []string{"offline", "disabled", "apply-failed", "conflict", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			s := newServer(t, true)
			a, b := newDevice(t, s, "a", "", "ask"), newDevice(t, s, "b", "", "ask")
			now := time.Now().UTC()
			a.eng.Now = func() time.Time { return now }
			b.eng.Now = a.eng.Now
			const p = "profile/x"
			a.src.set(p, "base")
			a.sync(t)
			b.sync(t)
			a.src.del(p)
			a.sync(t)
			deleted := a.eng.Current().Entries[p]
			if !deleted.Deleted || deleted.DeletedSeq == 0 {
				t.Fatal("unversioned deletion")
			}
			now = now.Add(181 * 24 * time.Hour)
			switch mode {
			case "disabled":
				b.eng.Wanted = func(path string) bool { return path != p }
				b.src.set("other", "publish another category")
				b.sync(t)
				b.eng.Wanted = nil
			case "apply-failed":
				b.eng.Source = failedMirror{b.src}
				if _, err := b.eng.Sync(t.Context()); err == nil {
					t.Fatal("expected failed local delete after server commit")
				}
				b.eng.Source = b.src
			case "conflict":
				b.src.set(p, "edited offline")
				if r := b.sync(t); len(r.Conflicts) != 1 {
					t.Fatal("missing delete conflict")
				}
				b.src.set(p, "base")
			case "legacy":
				if err := a.eng.UpdateManifest(t.Context(), func(m *Manifest) error {
					d := m.Devices["b"]
					d.LastSync, d.DeletesThrough = now, 0
					m.Devices["b"] = d
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			a.sync(t)
			m := a.eng.Current()
			if !m.Entries[p].Deleted || m.Devices["b"].DeletesThrough >= deleted.DeletedSeq || b.src.get(p) != "base" {
				t.Fatal("incomplete deletion counted as acknowledged")
			}
			now = now.Add(2 * time.Hour)
			if r := b.sync(t); len(r.Pushed) != 0 || b.src.get(p) != "" || !b.eng.Current().Entries[p].Deleted {
				t.Fatal("deletion not delivered, or collected before local apply")
			}
			now = now.Add(2 * time.Hour)
			b.sync(t)
			a.sync(t)
			for _, d := range []*device{a, b} {
				_, remote := d.eng.Current().Entries[p]
				_, base := d.eng.State.Base[p]
				if remote || base || d.src.get(p) != "" {
					t.Fatal("fully acknowledged deletion was not retired")
				}
			}
		})
	}
}

func TestDeleteCollectionAgeAndGeneration(t *testing.T) {
	s := newServer(t, false)
	a := newDevice(t, s, "a", "", "ask")
	now := time.Now().UTC()
	a.eng.Now = func() time.Time { return now }
	const p = "profile/x"
	a.src.set(p, "first")
	a.sync(t)
	a.src.del(p)
	a.sync(t)
	now = now.Add(179 * 24 * time.Hour)
	a.sync(t)
	old := a.eng.Current().Entries[p]
	if !old.Deleted || a.eng.Current().Devices["a"].DeletesThrough < old.DeletedSeq {
		t.Fatal("acknowledgement must not bypass retention")
	}
	a.src.set(p, "second")
	a.sync(t)
	a.src.del(p)
	a.sync(t)
	second := a.eng.Current().Entries[p]
	if !second.Deleted || second.DeletedSeq <= old.DeletedSeq || a.eng.Current().Devices["a"].DeletesThrough >= second.DeletedSeq {
		t.Fatal("the first acknowledgement covered a new deletion")
	}
	// An older writer drops unknown fields. Never guess an identity for
	// historic deletions from timestamps, device activity or local state.
	if err := a.eng.UpdateManifest(t.Context(), func(m *Manifest) error {
		en := m.Entries[p]
		en.DeletedSeq = 0
		m.Entries[p] = en
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(181 * 24 * time.Hour)
	a.sync(t)
	if en := a.eng.Current().Entries[p]; !en.Deleted || en.DeletedSeq <= second.DeletedSeq {
		t.Fatal("legacy deletion not re-enrolled")
	}
	now = now.Add(2 * time.Hour)
	a.sync(t)
	if _, ok := a.eng.Current().Entries[p]; ok {
		t.Fatal("expired confirmed deletion still stored")
	}
}
