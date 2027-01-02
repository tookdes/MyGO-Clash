package netlease

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type fakeKernel struct {
	rows                  []rule
	removed               []identity
	keep, failAdd, silent identity
	reads, failRead       int
}

func (k *fakeKernel) list() ([]rule, error) {
	k.reads++
	if k.reads == k.failRead {
		return nil, errors.New("interrupted dump")
	}
	return slices.Clone(k.rows), nil
}

func (k *fakeKernel) add(r rule) error {
	k.rows = append(k.rows, r)
	if r.identity == k.failAdd {
		return os.ErrExist // indistinguishable concurrent foreign insertion
	}
	return nil
}

func (k *fakeKernel) remove(r rule) error {
	k.removed = append(k.removed, r.identity)
	if r.identity == k.keep {
		return errors.New("busy")
	}
	if r.identity != k.silent {
		k.rows = slices.DeleteFunc(k.rows, func(other rule) bool { return r.identity == other.identity })
	}
	return nil
}

func testRule(tag, digest byte) rule {
	return rule{identity: identity{Slot: slot{2, 9000, tag}, Hash: [32]byte{digest}}}
}

func fixture(t *testing.T) (lease, *fakeKernel) {
	k := new(fakeKernel)
	return lease{path: filepath.Join(t.TempDir(), "net-lease.json"), scope: "boot/net", kernel: k}, k
}

func TestSweepOnlyConfirmedUniqueRules(t *testing.T) {
	l, k := fixture(t)
	a, b, c, d, e := testRule(200, 1), testRule(201, 2), testRule(202, 3), testRule(203, 4), testRule(204, 5)
	foreign := testRule(205, 1)
	k.rows = []rule{foreign}
	if err := l.install([]rule{a, b, c, d, e}); err != nil {
		t.Fatal(err)
	}
	k.rows[2] = testRule(201, 22) // externally replaced, same tag
	k.rows = append(k.rows, c)    // ambiguous duplicate
	k.keep, k.silent = d.identity, e.identity
	if err := l.sweep(); err == nil {
		t.Fatal("reported complete cleanup")
	}
	j, err := l.load()
	if err != nil || !slices.Equal(j.Owned, []identity{b.identity, c.identity, d.identity, e.identity}) || !slices.Equal(k.removed, []identity{a.identity, d.identity, e.identity}) {
		t.Fatalf("unexpected retained or removed claims: %+v %+v %v", j, k.removed, err)
	}
	k.keep, k.silent = identity{}, identity{}
	k.rows = []rule{foreign, d, e}
	if err := l.sweep(); err != nil {
		t.Fatal(err)
	}
	if err := l.sweep(); err != nil || len(k.rows) != 1 || k.rows[0].identity != foreign.identity || len(k.removed) != 5 {
		t.Fatal("retry was not idempotent", err)
	}
	if _, err := os.Stat(l.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale lease", err)
	}
}

func TestRefusedOrUnconfirmedCreationIsNotOwnership(t *testing.T) {
	l, k := fixture(t)
	a, b := testRule(201, 1), testRule(202, 2)
	k.failAdd = b.identity
	if err := l.install([]rule{a, b}); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if err := l.sweep(); err != nil || len(k.rows) != 1 || k.rows[0].identity != b.identity {
		t.Fatal("deleted refused rule", err)
	}
	if err := l.save(journal{Version: 1, Scope: l.scope, PID: 1, Pending: &b.identity}); err != nil {
		t.Fatal(err)
	}
	if err := l.sweep(); err == nil || len(k.removed) != 1 {
		t.Fatal("deleted from intent alone")
	}
	k.rows = nil
	if err := l.sweep(); err != nil {
		t.Fatal(err)
	}
}

func TestSweepFailsClosedAndRetriesReadback(t *testing.T) {
	l, k := fixture(t)
	a := testRule(201, 1)
	if err := l.install([]rule{a}); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(l.path)
	if err != nil {
		t.Fatal(err)
	}
	other := l
	other.scope = "different namespace"
	if err := other.sweep(); err == nil || len(k.removed) != 0 {
		t.Fatal("swept another network namespace")
	}
	k.failRead = k.reads + 1
	if err := l.sweep(); err == nil || len(k.removed) != 0 {
		t.Fatal("removed with incomplete baseline")
	}
	k.failRead = k.reads + 2
	if err := l.sweep(); err == nil || len(k.removed) != 1 {
		t.Fatal("trusted delete without post-check")
	}
	if data, err := os.ReadFile(l.path); err != nil || !slices.Equal(original, data) {
		t.Fatal("lost journal after failed verification")
	}
	if err := l.sweep(); err != nil || len(k.removed) != 1 {
		t.Fatal("could not reconcile missing rule", err)
	}
	if err := os.WriteFile(l.path, []byte(`{"Version":1`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := l.sweep(); err == nil || len(k.removed) != 1 {
		t.Fatal("accepted damaged journal")
	}
}

func TestUnknownFamilyDoesNotAuthorizeSweep(t *testing.T) {
	l, k := fixture(t)
	r := testRule(201, 1)
	r.Slot.Family = 99
	k.rows = []rule{r}
	if err := l.save(journal{Version: 1, Scope: l.scope, PID: 1, Owned: []identity{r.identity}}); err != nil {
		t.Fatal(err)
	}
	if err := l.sweep(); err == nil || len(k.removed) != 0 {
		t.Fatal("accepted unknown family", err)
	}
}

func TestWriteAheadFailurePreventsMutation(t *testing.T) {
	l, k := fixture(t)
	if err := os.Mkdir(l.path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := l.install([]rule{testRule(201, 1)}); err == nil || len(k.rows) != 0 {
		t.Fatal("installed without durable intent")
	}
}
