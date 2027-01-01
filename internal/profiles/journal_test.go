package profiles

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"testing"
)

func TestProfileJournalCrashBoundaries(t *testing.T) {
	for step := 0; step <= 4; step++ {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			m := newManager(t)
			p := Profile{UID: "profile", Type: TypeRemote, Name: "old", URL: "https://example.invalid"}
			if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
				t.Fatal(err)
			}
			if err := m.SetCurrent(p.UID); err != nil {
				t.Fatal(err)
			}
			if err := m.sealer.WriteFile(m.prevPath(p.UID), []byte("undo"), prevLabel(p.UID)); err != nil {
				t.Fatal(err)
			}
			before := profileFiles(t, m)
			next := m.draft()
			next.Items[m.find(p.UID)].Name = "new"
			next.hold(p.UID, []byte(candidateNode))
			next.Items = append(next.Items, Profile{UID: "extra", Name: "extra", Type: TypeLocal})
			writes := []itemWrite{{uid: p.UID, data: []byte(sub), prev: true}, {uid: p.UID, data: []byte(candidateNode)}, {uid: "extra", data: []byte(sub)}}
			if _, err := m.prepareJournal(writes); err != nil {
				t.Fatal(err)
			}
			for _, w := range writes[:min(step, len(writes))] {
				path, label := m.itemFile(w.uid, w.prev)
				if err := m.sealer.WriteFile(path, w.data, label); err != nil {
					t.Fatal(err)
				}
			}
			if step == 4 {
				// Commit published, cleanup interrupted. No stale journal
				// may roll back the new version.
				if err := m.writeIndex(next); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				reopened, err := Open(m.dir, m.sealer)
				if err != nil {
					t.Fatal(err)
				}
				if step == 4 {
					checkStoreVersion(t, reopened, p.UID, candidateNode, true)
					if !reflect.DeepEqual(reopened.List(), next.Index) {
						t.Fatal("stale recovery data rolled back a published commit")
					}
					continue
				}
				checkStoreVersion(t, reopened, p.UID, sub, false)
				after := profileFiles(t, reopened)
				delete(before, "index.bin") // sealing uses a fresh nonce
				delete(after, "index.bin")
				if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(reopened.List(), m.List()) {
					t.Fatal("mixed generations or lost undo record")
				}
			}
		})
	}
}

func TestProfileJournalPublicationLock(t *testing.T) {
	if dir := os.Getenv("MYGO_PROFILE_LOCK_TEST_DIR"); dir != "" {
		if lock, err := lockDirectory(dir); err == nil {
			lock.Close()
			t.Fatal("concurrent writer acquired lock")
		}
		return
	}
	m := newManager(t)
	peer, err := Open(m.dir, m.sealer)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := m.beginPublication()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	// Stop between writing the undo file and installing the marker.
	if err := m.sealer.WriteFile(m.undoPath(0), []byte("original"), "transaction"); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestProfileJournalPublicationLock$")
	cmd.Env = append(os.Environ(), "MYGO_PROFILE_LOCK_TEST_DIR="+m.dir)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	if _, err := Open(m.dir, m.sealer); err == nil {
		t.Fatal("second Open crossed a pending commit")
	}
	if _, err := os.Stat(m.undoPath(0)); err != nil {
		t.Fatal("in-flight undo deleted", err)
	}
	if err := peer.saveIndex(); err == nil {
		t.Fatal("concurrent metadata writer")
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.SetContent(GlobalRules, []byte("rules: []")); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetContent(GlobalRules, []byte("rules: [stale]")); err == nil {
		t.Fatal("stale manager overwrote newer index")
	}
	if _, err := peer.Export(); err == nil {
		t.Fatal("backed up a mixed-generation snapshot")
	}
	if _, _, err := peer.SyncView(); err == nil {
		t.Fatal("exported a mixed-generation snapshot")
	}
	if _, _, err := peer.runtimeSnapshot(); err == nil {
		t.Fatal("applied a mixed-generation snapshot")
	}
	if err := peer.saveIndex(); err == nil {
		t.Fatal("stale metadata replaced newer index")
	}
	if got, err := m.Content(GlobalRules); err != nil || string(got) != "rules: []" {
		t.Fatal(string(got), err)
	}
}

func TestProfileJournalOrphans(t *testing.T) {
	m := newManager(t)
	if err := m.sealer.WriteFile(m.undoPath(42), []byte("old body"), "old transaction"); err != nil {
		t.Fatal(err)
	}
	keep := []string{m.undoPath(1), m.undoPath(2) + ".bak", m.undoPath(0) + "3"}
	for _, name := range keep {
		if err := os.WriteFile(name, []byte("unrelated"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	bad := m.sealer.Seal([]byte("unrelated"), "other")
	bad[4]++
	if err := os.WriteFile(m.undoPath(1), bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(m.dir, m.sealer); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.undoPath(42)); !os.IsNotExist(err) {
		t.Fatal("orphan not collected", err)
	}
	for _, name := range keep {
		if _, err := os.Stat(name); err != nil {
			t.Fatal("removed unrelated file", err)
		}
	}
}

func TestProfileJournalInterruptedRecovery(t *testing.T) {
	m := newManager(t)
	writes := []itemWrite{{uid: GlobalRules}, {uid: GlobalMerge}}
	old, err := m.Export()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.prepareJournal(writes); err != nil {
		t.Fatal(err)
	}
	for _, w := range writes {
		if err := m.writeContent(w.uid, []byte("new")); err != nil {
			t.Fatal(err)
		}
	}
	undo, err := os.ReadFile(m.undoPath(1))
	if err != nil || bytes.Contains(undo, old.Contents[GlobalMerge]) {
		t.Fatal("unsealed recovery data", err)
	}
	if err := os.Remove(m.undoPath(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(m.dir, m.sealer); err == nil {
		t.Fatal("missing recovery data accepted")
	}
	if err := os.WriteFile(m.undoPath(1), undo, 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(m.dir, m.sealer)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reopened.Export(); err != nil || !reflect.DeepEqual(old, got) {
		t.Fatal("repeated undo did not restore both bodies", err)
	}
}
