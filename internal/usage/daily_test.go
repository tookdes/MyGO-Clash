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

func TestDailyDamageSurvivesFlushAndClearResetsProtection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	raw := []byte(`{"days":{"invalid":null}}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	s := Open(path)
	s.Observe(snap(0, 0))
	s.Observe(snap(1, 2))
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s = Open(path)
	if s.Query(StatsQuery{Range: "today"}).Down != 2 || !errors.Is(s.SnapshotError(), errIncompleteHistory) {
		t.Fatal("partial history must remain locally usable but not publishable")
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	data, _ := requireDaily(t, Open(path), 60)
	if !bytes.Equal(data, []byte(`{"days":{}}`)) {
		t.Fatalf("unexpected cleared snapshot %s", data)
	}
	files, err := filepath.Glob(path + ".corrupt-*")
	if err != nil || len(files) != 1 {
		t.Fatal("duplicated or lost the original history", err, files)
	}
	if saved, err := os.ReadFile(files[0]); err != nil || !bytes.Equal(saved, raw) {
		t.Fatal("damaged bytes were not preserved", err)
	}
}

func TestDailyDetailWindowAndRecovery(t *testing.T) {
	s := newStore(t)
	s.SetOptions(Options{Keep: 0})
	// A legacy day or import with totals only must not require a flows file.
	s.day(noon).Down = 42
	then := noon.AddDate(0, 0, -compactFlowDays)
	s.day(then).Down = 7
	if err := writeAtomic(s.flowPath(then.Format(dateFormat)), []byte(`{"rows":`)); err != nil {
		t.Fatal(err)
	}
	data, _ := requireDaily(t, s, 60)
	if !bytes.Contains(data, []byte(`"down":42`)) || !bytes.Contains(data, []byte(`"down":7`)) {
		t.Fatal("missing totals")
	}
	// The oldest date inside the window is still required. A cold file
	// repaired in place must be retried without a restart or cache fill.
	date := then.AddDate(0, 0, 1)
	s.day(date).Down = 11
	p := s.flowPath(date.Format(dateFormat))
	if err := writeAtomic(p, []byte(`{"rows":[["bad"]]}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DailyCompact(61); err == nil {
		t.Fatal("incomplete day made it into snapshot")
	}
	if err := writeAtomic(p, []byte(`{"rows":[["ok","b","c","d","e","f",1,0,11]]}`)); err != nil {
		t.Fatal(err)
	}
	if data, _ := requireDaily(t, s, 61); !bytes.Contains(data, []byte(`"ok"`)) {
		t.Fatal("valid legacy detail did not recover")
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
