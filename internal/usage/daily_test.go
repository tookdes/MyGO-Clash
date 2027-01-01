package usage

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func requireDaily(t *testing.T, s *Store, top int) ([]byte, time.Time) {
	t.Helper()
	data, updated, err := s.DailyCompact(top)
	if err != nil {
		t.Fatal(err)
	}
	return data, updated
}

func TestDailyCompact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	now := time.Date(2099, 1, 1, 1, 15, 0, 0, time.FixedZone("local", 8*3600))
	open := func() *Store {
		s := Open(path)
		s.now = func() time.Time { return now }
		return s
	}
	s := open()
	s.Observe(coreapi.Connections{})
	s.Observe(coreapi.Connections{UploadTotal: 1})
	first, updated := requireDaily(t, s, 60)
	if !updated.Equal(now.UTC().Truncate(time.Hour)) {
		t.Fatalf("unexpected update time %v", updated)
	}
	now = now.Add(22 * time.Hour)
	s.Observe(coreapi.Connections{UploadTotal: 2})
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s = open()
	if data, stamp := requireDaily(t, s, 60); !bytes.Equal(data, first) || !stamp.Equal(updated) {
		t.Fatal("same-day restart replaced snapshot")
	}
	live := s.Compact(60)
	if bytes.Equal(live, first) {
		t.Fatal("local data did not advance")
	}
	now = now.Add(time.Hour)
	second, changed := requireDaily(t, s, 60)
	if !bytes.Equal(second, live) || !changed.After(updated) {
		t.Fatal("local midnight did not refresh changed snapshot")
	}
	now = now.AddDate(0, 0, 1)
	if data, stamp := requireDaily(t, open(), 60); !bytes.Equal(data, second) || !stamp.Equal(changed) {
		t.Fatal("unchanged snapshot acquired a new timestamp")
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	if data, _ := requireDaily(t, open(), 60); !bytes.Equal(data, s.Compact(60)) {
		t.Fatal("cleared statistics survived restart")
	}
}

func TestCompactStableFlowTies(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "usage.json"))
	date := s.now().Format(dateFormat)
	d := newDay()
	s.days[date] = d
	f := s.flowsFor(date)
	for i := compactFlows + 9; i >= 0; i-- {
		name := fmt.Sprintf("%03d", i)
		d.Apps[name] = Entry{Up: 1}
		f.add(flowKey{App: name}, Entry{Up: 1})
	}
	want := s.Compact(60)
	src, err := ParseCompact(want)
	if err != nil {
		t.Fatal(err)
	}
	m := src.Flows[date]
	if m[flowKey{App: "399"}].Up != 1 || m[flowKey{App: "400"}].Up != 0 || m[otherFlow(0)].Up != 10 || src.Days[date].Apps[otherKey].Up != 350 {
		t.Fatal("incorrect tie break or dropped totals")
	}
	s.dirty = true
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s = Open(s.path)
	for range 5 {
		if !bytes.Equal(want, s.Compact(60)) {
			t.Fatal("compact bytes changed across restart or map traversal")
		}
	}
}

func TestDailyCannotPublishOldGenerationAfterClear(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "usage.json"))
	gen := s.snapshotGen
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	if err := s.publishDailySnapshot(gen, []byte("old history")); !errors.Is(err, errDailyInvalidated) {
		t.Fatalf("publish after clear: %v", err)
	}
	if _, err := os.Stat(s.snapshotPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cleared snapshot restored: %v", err)
	}
	temps, err := filepath.Glob(filepath.Join(filepath.Dir(s.snapshotPath()), ".usage-*"))
	if err != nil || len(temps) != 0 {
		t.Fatalf("staged data left after invalidation: %v, %v", temps, err)
	}
	if err := s.publishDailySnapshot(s.snapshotGen, []byte("new history")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(s.snapshotPath())
	if err != nil || string(data) != "new history" {
		t.Fatalf("current generation was not published: %q, %v", data, err)
	}
}
