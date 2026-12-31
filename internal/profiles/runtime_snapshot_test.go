package profiles

import "testing"

func TestSelectionAndRuntimeUseCapturedProfile(t *testing.T) {
	m := newManager(t)
	makeProfile := func(name string) Profile {
		t.Helper()
		p, err := m.Create(t.Context(), NewProfile{Type: TypeLocal, Name: name, Content: sub})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	first, second := makeProfile("first"), makeProfile("second")
	if err := m.SetCurrent(first.UID); err != nil {
		t.Fatal(err)
	}
	p, files, err := m.runtimeSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetCurrent(second.UID); err != nil {
		t.Fatal(err)
	}
	if err := m.RecordSelectionFor(p.UID, "Group", "Node"); err != nil {
		t.Fatal(err)
	}
	before, _ := m.Get(first.UID)
	after, _ := m.Current()
	if p.UID != first.UID || len(files[first.UID]) == 0 || len(before.Selected) != 1 || len(after.Selected) != 0 || after.UID != second.UID {
		t.Fatal("selection crossed profiles")
	}
}
