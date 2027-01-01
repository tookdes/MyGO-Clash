package profiles

import (
	"bytes"
	"os"
	"reflect"
	"testing"
	"testing/synctest"
)

// Block the atomic rename without relying on platform-specific permissions.
func blockIndex(t *testing.T, m *Manager) func() {
	t.Helper()
	path := m.indexPath()
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".saved", path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDeleteIndexFailure(t *testing.T) {
	for _, mode := range []string{"local", "sync", "tombstone"} {
		t.Run(mode, func(t *testing.T) {
			m := newManager(t)
			p, err := m.Create(t.Context(), NewProfile{Type: TypeLocal})
			if err != nil {
				t.Fatal(err)
			}
			ext, err := m.Extension(p.UID, TypeMerge)
			if err != nil {
				t.Fatal(err)
			}
			for _, uid := range []string{p.UID, ext} {
				if err := m.sealer.WriteFile(m.prevPath(uid), []byte("old"), prevLabel(uid)); err != nil {
					t.Fatal(err)
				}
			}
			m.index.Retries = map[string]retryState{p.UID: {Step: 2}}
			before := m.List()
			m.OnChange = func(string, bool) { t.Error("unexpected change") }
			m.OnSyncChange = func() { t.Error("unexpected sync") }
			restore := blockIndex(t, m)
			switch mode {
			case "local":
				err = m.Delete(p.UID)
			case "sync":
				err = m.DeleteFromSync(p.UID)
			case "tombstone":
				err = m.UpsertItem(nil, p.UID, nil)
			}
			restore()
			if err == nil || !reflect.DeepEqual(before, m.List()) || m.index.Retries[p.UID].Step != 2 {
				t.Errorf("failed deletion changed index or returned nil: %v", err)
			}
			for _, uid := range []string{p.UID, ext} {
				if _, err := os.Stat(m.contentPath(uid)); err != nil {
					t.Error(err)
				}
				if old, err := m.sealer.ReadFile(m.prevPath(uid), prevLabel(uid)); err != nil || !bytes.Equal(old, []byte("old")) {
					t.Errorf("lost previous version: %v", err)
				}
			}
			m.OnSyncChange = nil
			m.OnChange = nil
			if err := m.DeleteFromSync(p.UID); err != nil {
				t.Fatal(err)
			}
			if len(m.index.Retries) != 0 || m.List().Current != "" {
				t.Fatal("retry left stale metadata")
			}
			for _, uid := range []string{p.UID, ext} {
				for _, path := range []string{m.contentPath(uid), m.prevPath(uid)} {
					if _, err := os.Stat(path); !os.IsNotExist(err) {
						t.Errorf("not removed: %s", path)
					}
				}
			}
		})
	}
}

func TestFailedWritesLeaveStoreUnchanged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newManager(t)
		p := Profile{UID: "remote", Type: TypeRemote, URL: "mock", Prev: &Version{Size: 3}}
		if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
			t.Fatal(err)
		}
		if err := m.sealer.WriteFile(m.prevPath(p.UID), []byte("old"), prevLabel(p.UID)); err != nil {
			t.Fatal(err)
		}
		before, err := m.Export()
		if err != nil {
			t.Fatal(err)
		}
		files, err := os.ReadDir(m.dir)
		if err != nil {
			t.Fatal(err)
		}
		m.OnChange = func(string, bool) { t.Error("unexpected change") }
		m.OnSyncChange = func() { t.Error("unexpected sync") }
		restore := blockIndex(t, m)
		check := func(err error) {
			t.Helper()
			// The index is deliberately unreadable. A backup must not mix
			// its cached metadata with files from an unknown generation.
			if _, readErr := m.Export(); readErr == nil {
				t.Fatal("export accepted an unverifiable index")
			}
			restore()
			after, readErr := m.Export()
			if err == nil || readErr != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("mutation err=%v, export err=%v, store changed=%t", err, readErr, !reflect.DeepEqual(before, after))
			}
			restore = blockIndex(t, m)
		}
		_, err = m.Create(t.Context(), NewProfile{Type: TypeLocal})
		check(err)
		_, err = m.Extension(p.UID, TypeRules)
		check(err)
		name := "changed"
		_, err = m.Patch(p.UID, Patch{Name: &name})
		check(err)
		check(m.Reorder([]string{p.UID}))
		check(m.SetCurrentQuiet(p.UID))
		check(m.SetContent(p.UID, []byte("proxies: []")))
		check(m.UpsertItem(&p, p.UID, []byte("replacement")))
		check(m.Import(Bundle{Index: Index{Items: []Profile{p}}, Contents: map[string][]byte{p.UID: []byte("replacement")}}))
		_, err = m.Rollback(p.UID)
		check(err)
		synctest.Wait()
		restore()
		if old, err := m.sealer.ReadFile(m.prevPath(p.UID), prevLabel(p.UID)); err != nil || string(old) != "old" {
			t.Fatalf("rollback destroyed history: %q, %v", old, err)
		}
		if after, err := os.ReadDir(m.dir); err != nil || len(after) != len(files) {
			t.Fatalf("unexpected files: %v, %v", after, err)
		}
	})
}

func TestDeleteProtectsSharedAndUnrelatedItems(t *testing.T) {
	m := newManager(t)
	for _, p := range []Profile{
		{UID: "shared", Type: TypeMerge},
		{UID: "other", Type: TypeLocal, Option: Option{Merge: "shared"}},
		{UID: "owner", Type: TypeLocal, Option: Option{Merge: "shared", Rules: GlobalRules, Script: "other"}},
	} {
		if err := m.UpsertItem(&p, p.UID, []byte("body")); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Delete("owner"); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []string{"other", "shared", GlobalRules} {
		if _, err := m.Content(uid); err != nil {
			t.Fatal(uid, err)
		}
	}
	if err := m.SetCurrent("other"); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		changes := make(chan bool, 2)
		m.OnChange = func(uid string, content bool) {
			changes <- uid == "" && content && m.List().Current == "other"
		}
		m.OnSyncChange = func() { t.Error("tombstone echoed to sync") }
		for range 2 {
			if err := m.UpsertItem(nil, "shared", nil); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if len(changes) != 1 || !<-changes {
			t.Error("expected one runtime change for the unlinked extension")
		}
	})
	if p, err := m.Get("other"); err != nil || p.Option.Merge != "" {
		t.Fatalf("dangling link: %+v, %v", p, err)
	}
}
