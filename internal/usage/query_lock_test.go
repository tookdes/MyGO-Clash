package usage

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func seedMultiDayStore(t *testing.T, numDays, flowsPerDay int) (*Store, time.Time) {
	t.Helper()
	dir := t.TempDir()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	s := Open(filepath.Join(dir, "usage.json"))
	s.now = func() time.Time { return now }

	for d := numDays - 1; d >= 0; d-- {
		k := now.AddDate(0, 0, -d).Format(dateFormat)
		day := newDay()
		m := make(map[flowKey]Entry, flowsPerDay)
		for i := range flowsPerDay {
			app := fmt.Sprintf("app-%02d", i%10)
			site := fmt.Sprintf("site-%04d.example.com", i)
			node := fmt.Sprintf("node-%02d", i%5)
			fk := flowKey{
				App:     app,
				Site:    site,
				Node:    node,
				Rule:    "DOMAIN-SUFFIX,example.com",
				Policy:  "Proxy",
				Country: "US",
				Hour:    int8(i % 24),
			}
			e := Entry{Up: 100, Down: 200, Conns: 1}
			m[fk] = e
			day.addEntry(e)
			day.Hours[fk.Hour].addEntry(e)
			bump(day.Apps, app, e)
			bump(day.Sites, site, e)
			bump(day.Nodes, node, e)
		}
		s.days[k] = day
		if err := writeAtomic(s.flowPath(k), encodeFlows(m)); err != nil {
			t.Fatal(err)
		}
	}
	s.dirty = true
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	// Reopen so historical days are uncached on disk.
	s2 := Open(filepath.Join(dir, "usage.json"))
	s2.now = func() time.Time { return now }
	// Warm up today's flows in memory and seed Observe baseline.
	s2.Observe(coreapi.Connections{})
	s2.Observe(coreapi.Connections{UploadTotal: 10, DownloadTotal: 20})
	return s2, now
}

func TestQueryWithDoesNotStallConcurrentObserve(t *testing.T) {
	s, _ := seedMultiDayStore(t, 35, 500)

	done := make(chan StatsReport, 1)
	go func() {
		done <- s.QueryWith(StatsQuery{
			Range: "30d",
			Where: map[string]string{DimApp: "app-01"},
		}, true)
	}()

	// Poll Observe, Closed, and Flush while the multi-day filtered query reads
	// historical flow files from disk. None should stall for the query's duration.
	var maxObserve time.Duration
	for i := int64(1); i <= 10; i++ {
		time.Sleep(2 * time.Millisecond)
		start := time.Now()
		s.Observe(coreapi.Connections{UploadTotal: 10 + i*10, DownloadTotal: 20 + i*20})
		if d := time.Since(start); d > maxObserve {
			maxObserve = d
		}
		_ = s.Closed(ClosedQuery{Limit: 10})
	}

	r := <-done
	if r.Up == 0 || r.Down == 0 || r.Prev == nil || r.Prev.Up == 0 {
		t.Fatalf("filtered query returned incomplete report: %+v", r)
	}
	if maxObserve > 100*time.Millisecond {
		t.Fatalf("Observe stalled for %v during filtered multi-day QueryWith", maxObserve)
	}
}

func TestExportCompactAndClearConcurrently(t *testing.T) {
	s, _ := seedMultiDayStore(t, 14, 200)

	var wg sync.WaitGroup
	wg.Add(5)
	go func() {
		defer wg.Done()
		_ = s.QueryWith(StatsQuery{Range: "7d", Where: map[string]string{DimApp: "app-01"}}, true)
	}()
	go func() {
		defer wg.Done()
		_ = s.Export("", "", "dev")
	}()
	go func() {
		defer wg.Done()
		_ = s.ExportCSV("", "", "dev", nil)
	}()
	go func() {
		defer wg.Done()
		_ = s.Compact(20)
		_, _, _ = s.DailyCompact(20)
	}()
	go func() {
		defer wg.Done()
		for i := int64(1); i <= 5; i++ {
			s.Observe(coreapi.Connections{UploadTotal: 100 + i, DownloadTotal: 200 + i})
		}
		_ = s.Flush()
		_ = s.Clear()
	}()
	wg.Wait()

	// After Clear, subsequent queries and DailyCompact must reflect the empty store.
	if r := s.Query(StatsQuery{Range: "30d"}); r.Up != 0 || r.Down != 0 {
		t.Fatalf("expected empty store after Clear, got %+v", r)
	}
}
