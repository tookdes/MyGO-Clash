package profiles

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func profileFiles(t *testing.T, m *Manager) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string)
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(m.dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = string(data)
	}
	return files
}

func TestUIDCollisionBeforeWriteOrCleanup(t *testing.T) {
	m := newManager(t)
	p := Profile{UID: "abc", Type: TypeLocal, Prev: &Version{Size: 3}}
	alias := Profile{UID: "ABC", Type: TypeLocal}
	if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
		t.Fatal(err)
	}
	if err := m.sealer.WriteFile(m.prevPath(p.UID), []byte("old"), prevLabel(p.UID)); err != nil {
		t.Fatal(err)
	}
	before, files := m.List(), profileFiles(t, m)
	check := func(err error) {
		t.Helper()
		if err == nil || !reflect.DeepEqual(before, m.List()) || !reflect.DeepEqual(files, profileFiles(t, m)) {
			t.Fatalf("expected rejection without touching index or files, got %v", err)
		}
	}
	check(m.UpsertItem(&alias, alias.UID, []byte("replacement")))
	check(m.SetContent(alias.UID, []byte(sub)))
	check(m.Import(Bundle{Index: Index{Items: []Profile{alias}}, Contents: map[string][]byte{alias.UID: []byte("replacement")}}))
	check(m.Import(Bundle{Index: Index{Items: []Profile{{UID: "xyz"}, {UID: "XYZ"}}}}))
	check(m.Import(Bundle{Index: Index{Items: []Profile{{UID: "\u00e9"}, {UID: "E\u0301"}}}}))

	// Simulate a legacy case-insensitive directory: two index entries,
	// but only one physical file and one previous version.
	m.index.Items = append(m.index.Items, alias)
	if err := m.saveIndex(); err != nil {
		t.Fatal(err)
	}
	before, files = m.List(), profileFiles(t, m)
	_, err := Open(m.dir, m.sealer)
	check(err)
	check(m.SetContent(p.UID, []byte("proxies: []")))
	check(m.UpsertItem(nil, alias.UID, nil))
}

func TestGlobalUIDReservations(t *testing.T) {
	m := newManager(t)
	for _, g := range globalExtensions {
		alias := Profile{UID: strings.ToUpper(g.uid), Type: g.kind}
		wrong := Profile{UID: g.uid, Type: TypeLocal}
		if m.UpsertItem(&alias, alias.UID, []byte("bad")) == nil || m.UpsertItem(&wrong, wrong.UID, []byte("bad")) == nil {
			t.Fatalf("allowed replacement of %s", g.uid)
		}
	}
	owner := Profile{UID: "owner", Type: TypeLocal, Option: Option{Rules: "RULES", Merge: GlobalMerge}}
	if err := m.Import(Bundle{Index: Index{Items: []Profile{owner}}, Contents: map[string][]byte{owner.UID: []byte(sub)}}); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteFromSync(owner.UID); err != nil {
		t.Fatal(err)
	}
	for _, g := range globalExtensions {
		if data, err := m.Content(g.uid); err != nil || string(data) != template(g.kind) {
			t.Fatalf("lost %s: %v", g.uid, err)
		}
	}

	// An old index without canonical Rules must not trigger an overwrite.
	m.index.Items[m.find(GlobalRules)].UID = "rules"
	if err := m.saveIndex(); err != nil {
		t.Fatal(err)
	}
	files := profileFiles(t, m)
	if _, err := Open(m.dir, m.sealer); err == nil || !reflect.DeepEqual(files, profileFiles(t, m)) {
		t.Fatalf("unsafe global bootstrap: %v", err)
	}
}
