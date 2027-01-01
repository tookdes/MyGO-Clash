package profiles

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func storeRuntime(t *testing.T, m *Manager) *Runtime {
	t.Helper()
	rt, err := m.Generate(t.Context(), Inputs{})
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

func storeConfirm(t *testing.T, m *Manager, rt *Runtime) {
	t.Helper()
	if err := m.ConfirmApplied(rt); err != nil {
		t.Fatal(err)
	}
}

func storeReject(t *testing.T, m *Manager, rt *Runtime, want bool) {
	t.Helper()
	_, ok, err := m.RollbackFailed(rt.RollbackContext(t.Context()), rt.ProfileUID, rt.ContentHash, time.Minute)
	if err != nil || ok != want {
		t.Fatalf("rollback = %t, want %t: %v", ok, want, err)
	}
}

func checkStoreVersion(t *testing.T, m *Manager, uid, body string, held bool) {
	t.Helper()
	got, err := m.Content(uid)
	if err != nil || string(got) != body {
		t.Fatalf("wrong local body: %q, %v", got, err)
	}
	b, excluded, err := m.ExportForSync()
	published, present := b.Contents[uid]
	if err != nil || slices.Contains(excluded, uid) != held || present == held || present && string(published) != body {
		t.Fatalf("held = %v, published = %t, want held = %t: %v", excluded, present, held, err)
	}
	if held && m.index.Unconfirmed[uid] != sha256.Sum256(got) {
		t.Fatal("hold does not match local body")
	}
}

func TestStoreRefreshPreservesConfirmedFallback(t *testing.T) {
	var step atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := step.Add(1)
		w.Header().Set("Profile-Update-Interval", fmt.Sprint(n))
		if n == 1 {
			fmt.Fprint(w, sub)
		} else {
			fmt.Fprint(w, candidateNode)
		}
	}))
	defer s.Close()
	m := newManager(t)
	p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: s.URL})
	if err != nil {
		t.Fatal(err)
	}
	uid := p.UID
	initial := storeRuntime(t, m)
	storeConfirm(t, m, initial)
	if _, err := m.Update(t.Context(), uid, nil); err != nil {
		t.Fatal(err)
	}
	candidate := storeRuntime(t, m)
	name, desc := "renamed", "edited"
	if _, err := m.Patch(uid, Patch{Name: &name, Desc: &desc}); err != nil {
		t.Fatal(err)
	}
	repeat, err := m.Update(t.Context(), uid, nil)
	if err != nil || repeat.Suggested != 180 || repeat.Prev == nil || *repeat.Prev != *p.version() {
		t.Fatalf("metadata or undo point lost: %+v, %v", repeat, err)
	}
	checkStoreVersion(t, m, uid, candidateNode, true)
	storeReject(t, m, candidate, true)
	storeReject(t, m, candidate, false)
	storeReject(t, m, storeRuntime(t, m), false)
	storeConfirm(t, m, initial)
	checkStoreVersion(t, m, uid, sub, true)
	if restored, err := m.Get(uid); err != nil || restored.Name != name || restored.Desc != desc || *restored.version() != *p.version() {
		t.Fatalf("wrong rollback metadata: %+v, %v", restored, err)
	}
	storeConfirm(t, m, storeRuntime(t, m))
	checkStoreVersion(t, m, uid, sub, false)
	if _, err := m.Rollback(uid); err != nil {
		t.Fatal(err)
	}
	storeConfirm(t, m, candidate)
	storeReject(t, m, candidate, false)
	storeReject(t, m, storeRuntime(t, m), false)
	checkStoreVersion(t, m, uid, candidateNode, true)
	storeConfirm(t, m, storeRuntime(t, m))
	if _, err := m.Update(t.Context(), uid, nil); err != nil {
		t.Fatal(err)
	}
	storeReject(t, m, storeRuntime(t, m), false)
	checkStoreVersion(t, m, uid, candidateNode, false)
}

func TestStoreConfirmationWriteFailure(t *testing.T) {
	m := newManager(t)
	url, serve := candidateServer(t, sub)
	p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: url})
	if err != nil {
		t.Fatal(err)
	}
	first := storeRuntime(t, m)
	storeConfirm(t, m, first)
	serve(candidateNode)
	if _, err := m.Update(t.Context(), p.UID, nil); err != nil {
		t.Fatal(err)
	}
	rt := storeRuntime(t, m)
	restore := blockIndex(t, m)
	err = m.ConfirmApplied(rt)
	restore()
	if err == nil {
		t.Fatal("accepted a failed confirmation write")
	}
	storeReject(t, m, rt, false)
	old := *first
	old.ContentHash = rt.ContentHash // same bytes, stale token
	storeConfirm(t, m, &old)
	checkStoreVersion(t, m, p.UID, candidateNode, true)
	storeConfirm(t, m, rt)
	checkStoreVersion(t, m, p.UID, candidateNode, false)
}

func TestStoreRestartIsolatesHeldGeneration(t *testing.T) {
	url, serve := candidateServer(t, sub)
	m := newManager(t)
	p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: url})
	if err != nil {
		t.Fatal(err)
	}
	storeConfirm(t, m, storeRuntime(t, m))
	serve(candidateNode)
	if _, err := m.Update(t.Context(), p.UID, nil); err != nil {
		t.Fatal(err)
	}
	old := storeRuntime(t, m)
	m, err = Open(m.dir, m.sealer)
	if err != nil {
		t.Fatal(err)
	}
	current := storeRuntime(t, m)
	storeReject(t, m, old, false)
	storeReject(t, m, current, false)
	storeConfirm(t, m, old)
	checkStoreVersion(t, m, p.UID, candidateNode, true)
	storeConfirm(t, m, current)
	checkStoreVersion(t, m, p.UID, candidateNode, false)
}

func TestStoreInactiveSubscriptionRequiresOwnConfirmation(t *testing.T) {
	m := newManager(t)
	local, err := m.Create(t.Context(), NewProfile{Type: TypeLocal, Name: "selected", Content: sub})
	if err != nil {
		t.Fatal(err)
	}
	url, serve := candidateServer(t, sub)
	p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: url})
	if err != nil {
		t.Fatal(err)
	}
	storeConfirm(t, m, storeRuntime(t, m)) // same bytes, different subscription
	checkStoreVersion(t, m, p.UID, sub, true)
	if err := m.SetCurrent(p.UID); err != nil {
		t.Fatal(err)
	}
	accepted := storeRuntime(t, m)
	storeConfirm(t, m, accepted)
	checkStoreVersion(t, m, p.UID, sub, false)
	if err := m.SetCurrent(local.UID); err != nil {
		t.Fatal(err)
	}
	serve(candidateNode)
	if _, err := m.Update(t.Context(), p.UID, nil); err != nil {
		t.Fatal(err)
	}
	checkStoreVersion(t, m, p.UID, candidateNode, true)
	m, err = Open(m.dir, m.sealer)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetCurrent(p.UID); err != nil {
		t.Fatal(err)
	}
	storeConfirm(t, m, accepted)
	checkStoreVersion(t, m, p.UID, candidateNode, true)
	storeConfirm(t, m, storeRuntime(t, m))
	checkStoreVersion(t, m, p.UID, candidateNode, false)
}

func TestStoreCrashAroundHeldBodyRename(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		t.Run(fmt.Sprintf("replaced=%t", replaced), func(t *testing.T) {
			m := newManager(t)
			p := Profile{UID: "remote", Type: TypeRemote, URL: "https://example.invalid"}
			if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
				t.Fatal(err)
			}
			if err := m.SetCurrent(p.UID); err != nil {
				t.Fatal(err)
			}
			next := m.draft()
			next.hold(p.UID, []byte(candidateNode))
			// A failed body write must undo the guard on disk as well.
			if err := m.commitLocked(next, itemWrite{uid: "invalid/path"}); err == nil {
				t.Fatal("invalid write succeeded")
			}
			before, err := Open(m.dir, m.sealer)
			if err != nil {
				t.Fatal(err)
			}
			checkStoreVersion(t, before, p.UID, sub, false)
			// Legacy hold-only indexes have no undo files. Keep the body
			// quarantined regardless of which rename reached disk.
			if err := m.writeIndex(next); err != nil {
				t.Fatal(err)
			}
			body := sub
			if replaced {
				body = candidateNode
				if err := m.writeContent(p.UID, []byte(body)); err != nil {
					t.Fatal(err)
				}
			}
			// Simulate exit before the final index replacement.
			reopened, err := Open(m.dir, m.sealer)
			if err != nil {
				t.Fatal(err)
			}
			checkStoreVersion(t, reopened, p.UID, body, true)
			storeConfirm(t, reopened, storeRuntime(t, reopened))
			checkStoreVersion(t, reopened, p.UID, body, false)
		})
	}
}
