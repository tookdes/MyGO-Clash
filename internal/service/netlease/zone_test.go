package netlease

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type testZone struct {
	id, assignment              string
	idx                         int
	adds, removes, reads        int
	addErr, removeErr, indexErr error
	failRead                    int
	ignoreAdd, ignoreRemove     bool
}

func (s *testZone) owner() string { return s.id }
func (s *testZone) zone(context.Context, string) (string, error) {
	s.reads++
	if s.failRead == s.reads {
		return "", context.DeadlineExceeded
	}
	return s.assignment, nil
}
func (s *testZone) add(context.Context, string) error {
	s.adds++
	if !s.ignoreAdd {
		s.assignment = trusted
	}
	return s.addErr
}
func (s *testZone) remove(context.Context, string) error {
	s.removes++
	if !s.ignoreRemove {
		s.assignment = ""
	}
	return s.removeErr
}
func zoneFixture(t *testing.T) (zoneJournal, *testZone, Device) {
	t.Helper()
	s := &testZone{id: "bus:1.3", idx: 9}
	j := zoneJournal{path: filepath.Join(t.TempDir(), "firewalld.json"), scope: "boot/net", index: func(string) (int, error) { return s.idx, s.indexErr }}
	return j, s, Device{Name: "tun0", Index: s.idx}
}

func checkZoneState(t *testing.T, j zoneJournal, expected string) {
	t.Helper()
	r, err := j.load()
	if err != nil || r.State != expected {
		t.Fatalf("journal state %q want %q: %v", r.State, expected, err)
	}
	if expected == "" {
		if _, err := os.Lstat(j.path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("journal not retired")
		}
	}
}

func TestTrustTimeoutCleanupAndReload(t *testing.T) {
	j, s, device := zoneFixture(t)
	set := func(d Device) error { return j.reconcile(t.Context(), s, d) }
	s.addErr = context.DeadlineExceeded
	s.ignoreAdd = true
	if !errors.Is(set(device), context.DeadlineExceeded) {
		t.Fatal("timeout not propagated")
	}
	checkZoneState(t, j, zoneAdding)
	if err := set(Device{}); err != nil || s.removes != 0 {
		t.Fatal("absence should retire intent without issuing remove", err)
	}
	checkZoneState(t, j, "")
	s.ignoreAdd = false
	if !errors.Is(set(device), context.DeadlineExceeded) {
		t.Fatal("lost ACK not propagated")
	}
	if !errors.Is(set(Device{}), errZoneAmbiguous) || s.removes != 0 || s.assignment != trusted {
		t.Fatal("lost ACK became permission to delete")
	}
	checkZoneState(t, j, zoneAdding)
	s.assignment = "" // daemon reload finally clears the unconfirmed write
	s.addErr = nil
	if err := set(device); err != nil {
		t.Fatal(err)
	}
	if err := set(device); err != nil || s.adds != 3 {
		t.Fatal("duplicate trust or missing retry", err)
	}
	checkZoneState(t, j, zoneOwned)
	s.assignment = ""
	if err := set(device); err != nil || s.adds != 4 || s.assignment != trusted {
		t.Fatal("assignment not repaired after reload", err)
	}
	s.idx = 0 // interface gone; simulate service startup with only the journal
	fresh := zoneJournal{path: j.path, scope: j.scope, index: j.index}
	if err := fresh.reconcile(t.Context(), s, Device{}); err != nil || s.removes != 1 || s.assignment != "" {
		t.Fatal("lost confirmed assignment on crash", err)
	}
	checkZoneState(t, j, "")
}

func TestTrustKeepsForeignAssignments(t *testing.T) {
	for _, baseline := range []string{trusted, "public"} {
		j, s, d := zoneFixture(t)
		s.assignment = baseline
		err := j.reconcile(t.Context(), s, d)
		if (baseline == trusted && err != nil) || (baseline != "trusted" && !errors.Is(err, errZoneConflict)) {
			t.Fatal("unexpected zone conflict", err)
		}
		if err := j.reconcile(t.Context(), s, Device{}); err != nil || s.adds != 0 || s.removes != 0 || s.assignment != baseline {
			t.Fatal("modified a preexisting zone", err)
		}
		checkZoneState(t, j, "")
	}
	j, s, d := zoneFixture(t)
	s.addErr = errZoneConflict // lost a race between baseline and add
	if !errors.Is(j.reconcile(t.Context(), s, d), errZoneConflict) {
		t.Fatal("missing conflict")
	}
	checkZoneState(t, j, "")
	if err := j.reconcile(t.Context(), s, Device{}); err != nil || s.removes != 0 || s.assignment != trusted {
		t.Fatal("removed winner of conflicting add", err)
	}
}

func TestTrustDoesNotReplayAcrossIdentityChanges(t *testing.T) {
	for _, tc := range []string{"namespace", "daemon", "interface", "index failed", "unknown read", "zone changed"} {
		t.Run(tc, func(t *testing.T) {
			j, s, d := zoneFixture(t)
			if err := j.reconcile(t.Context(), s, d); err != nil {
				t.Fatal(err)
			}
			old := j
			switch tc {
			case "namespace":
				j.scope = "foreign"
			case "daemon":
				s.id = "another-bus:1.3"
			case "interface":
				s.idx++
			case "index failed":
				s.indexErr = context.DeadlineExceeded
			case "unknown read":
				s.failRead = s.reads + 1
			case "zone changed":
				s.assignment = "work"
			}
			err := j.reconcile(t.Context(), s, Device{})
			if (err == nil) != (tc == "zone changed") || s.removes != 0 {
				t.Fatalf("lost identity, removal=%d err=%v", s.removes, err)
			}
			if tc == "zone changed" {
				checkZoneState(t, j, "")
			} else if tc == "interface" {
				checkZoneState(t, j, zoneReused)
				s.idx = 0
				if !errors.Is(j.reconcile(t.Context(), s, Device{}), errZoneAmbiguous) || s.removes != 0 {
					t.Fatal("replacement exit resurrected removal authority")
				}
			} else {
				checkZoneState(t, old, zoneOwned)
			}
		})
	}
}

func TestTrustSameOwnerReopenAndDeniedCleanup(t *testing.T) {
	j, s, d := zoneFixture(t)
	if err := j.reconcile(t.Context(), s, d); err != nil {
		t.Fatal(err)
	}
	if !j.live {
		t.Fatal("live receipt not retained")
	}
	s.idx++
	d.Index = s.idx
	if err := j.reconcile(t.Context(), s, d); err != nil || s.adds != 1 || s.removes != 0 {
		t.Fatal("reopen lost binding", err)
	}
	s.ignoreRemove = true
	s.removeErr = errZoneDenied
	if !errors.Is(j.reconcile(t.Context(), s, Device{}), errZoneDenied) {
		t.Fatal("denial not visible")
	}
	checkZoneState(t, j, zoneOwned)
	s.ignoreRemove = false
	s.removeErr = nil
	if err := j.reconcile(t.Context(), s, Device{}); err != nil || s.removes != 2 || s.assignment != "" {
		t.Fatal("confirmed denial prevented retry", err)
	}
	checkZoneState(t, j, "")
}

func TestTrustReadbackAndStaleRemoval(t *testing.T) {
	j, s, d := zoneFixture(t)
	s.ignoreAdd = true
	if err := j.reconcile(t.Context(), s, d); err == nil {
		t.Fatal("missing add readback accepted")
	}
	checkZoneState(t, j, "")
	s.ignoreAdd = false
	s.failRead = s.reads + 2
	if err := j.reconcile(t.Context(), s, d); err == nil {
		t.Fatal("failed add readback accepted")
	}
	checkZoneState(t, j, zoneOwned)
	s.failRead = s.reads + 2
	if err := j.reconcile(t.Context(), s, Device{}); err == nil || s.removes != 1 {
		t.Fatal("failed remove readback accepted")
	}
	checkZoneState(t, j, zoneRemoving)
	s.assignment = trusted // another actor acquired the same name after the remove
	if !errors.Is(j.reconcile(t.Context(), s, Device{}), errZoneAmbiguous) || s.removes != 1 {
		t.Fatal("replayed removal after missing readback")
	}
	s.assignment = ""
	if err := j.reconcile(t.Context(), s, Device{}); err != nil {
		t.Fatal(err)
	}
	checkZoneState(t, j, "")
}

func TestTrustRequiresLiveLinkAndWritableJournal(t *testing.T) {
	j, s, d := zoneFixture(t)
	s.idx++
	if !errors.Is(j.reconcile(t.Context(), s, d), errDeviceChanged) {
		t.Fatal("trusted recycled name")
	}
	s.idx = d.Index
	if err := j.reconcile(t.Context(), s, Device{Name: "tun+", Index: s.idx}); err == nil {
		t.Fatal("accepted wildcard")
	}
	if err := os.WriteFile(j.path, []byte(`{"Device":{"Name":"tun0"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := j.reconcile(t.Context(), s, d); err == nil {
		t.Fatal("overwrote corrupt evidence")
	}
	j.path = filepath.Join(j.path, "unwritable")
	if err := j.reconcile(t.Context(), s, d); err == nil || s.adds != 0 || s.removes != 0 {
		t.Fatal("mutated before journal was safe")
	}
}
