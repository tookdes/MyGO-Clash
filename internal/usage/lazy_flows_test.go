package usage

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseCompactLazyFlowsAndMemoization(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	blob := buildCompactFixture(t, 10, 5, now)

	var decodeCalls atomic.Int64
	orig := decodeFlowsFn
	decodeFlowsFn = func(data []byte) (map[flowKey]Entry, error) {
		decodeCalls.Add(1)
		return orig(data)
	}
	t.Cleanup(func() { decodeFlowsFn = orig })

	src, err := ParseCompact(blob)
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeCalls.Load(); got != 0 {
		t.Fatalf("ParseCompact eagerly decoded %d flow days, want 0", got)
	}

	store := Open(filepath.Join(t.TempDir(), "local.json"))
	store.now = func() time.Time { return now }

	// Default query (empty Where) must not invoke decodeFlows at all.
	rDefault := store.QueryWith(StatsQuery{Range: "7d", Top: 10}, false, src)
	if got := decodeCalls.Load(); got != 0 {
		t.Fatalf("QueryWith with empty Where invoked decodeFlows %d times, want 0", got)
	}
	if rDefault.Up == 0 || rDefault.Down == 0 || rDefault.Oldest != now.AddDate(0, 0, -9).Format(dateFormat) {
		t.Fatalf("unexpected default report: %+v", rDefault)
	}

	// Single-day filtered query ("today"): should decode only today (2026-06-15) and
	// its 1-day comparison period (2026-06-14) = 2 days total, not all 10 days.
	qToday := StatsQuery{Range: "today", Top: 10, Where: map[string]string{DimApp: "app-01"}}
	r1 := store.QueryWith(qToday, false, src)
	if got := decodeCalls.Load(); got != 2 {
		t.Fatalf("today Where query decoded %d days, want 2 (today + prev day)", got)
	}
	if r1.Down == 0 || r1.Partial || r1.Prev == nil || r1.Prev.Down == 0 {
		t.Fatalf("unexpected filtered today report: %+v", r1)
	}

	// Repeating the same or different Where filter on the same range reuses memoized maps.
	r2 := store.QueryWith(qToday, false, src)
	if got := decodeCalls.Load(); got != 2 {
		t.Fatalf("repeated today Where query decoded %d days total, want 2", got)
	}
	if !reflect.DeepEqual(r1, r2) {
		t.Fatalf("repeated query mismatch:\nfirst:  %+v\nsecond: %+v", r1, r2)
	}
	_ = store.QueryWith(StatsQuery{Range: "today", Top: 10, Where: map[string]string{DimSite: "site-001.example.com"}}, false, src)
	if got := decodeCalls.Load(); got != 2 {
		t.Fatalf("different Where filter on same range decoded %d days total, want 2", got)
	}

	// Expanding to a 3-day custom range (June 13..15) + 3-day prev (June 10..12) = 6 days total.
	// June 14 and 15 are already memoized, so only 4 new days should be decoded (total 6).
	q3d := StatsQuery{
		From:  now.AddDate(0, 0, -2).Format(dateFormat),
		To:    now.Format(dateFormat),
		Top:   10,
		Where: map[string]string{DimApp: "app-01"},
	}
	_ = store.QueryWith(q3d, false, src)
	if got := decodeCalls.Load(); got != 6 {
		t.Fatalf("3-day Where query decoded %d days total, want 6", got)
	}
}

func TestParseCompactEquivalenceWithDirectSourceAndPartial(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	blob := buildCompactFixture(t, 5, 8, now)

	// Drop flows for one day inside the 5-day window to verify Partial behavior.
	var cf compactFile
	if err := json.Unmarshal(blob, &cf); err != nil {
		t.Fatal(err)
	}
	missingDate := now.AddDate(0, 0, -2).Format(dateFormat)
	delete(cf.Flows, missingDate)
	modifiedBlob, err := json.Marshal(cf)
	if err != nil {
		t.Fatal(err)
	}

	lazySrc, err := ParseCompact(modifiedBlob)
	if err != nil {
		t.Fatal(err)
	}

	// Build an eager direct Source{Days, Flows} from the exact same compactFile.
	directSrc := Source{
		Days:  map[string]*Day{},
		Flows: map[string]map[flowKey]Entry{},
	}
	for k, d := range cf.Days {
		if d != nil {
			directSrc.Days[k] = d.fixed()
		}
	}
	for k, raw := range cf.Flows {
		if m, err := decodeFlows(raw); err == nil {
			directSrc.Flows[k] = m
		}
	}

	store := Open(filepath.Join(t.TempDir(), "local.json"))
	store.now = func() time.Time { return now }

	queries := []StatsQuery{
		{Range: "today", Top: 10},
		{Range: "7d", Top: 10},
		{Range: "all", Top: 10},
		{Range: "today", Top: 10, Where: map[string]string{DimApp: "app-01"}},
		{Range: "7d", Top: 10, Where: map[string]string{DimApp: "app-01"}},
		{Range: "7d", Top: 10, Where: map[string]string{WhereHour: "01"}},
	}
	for _, q := range queries {
		got := store.QueryWith(q, false, lazySrc)
		want := store.QueryWith(q, false, directSrc)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("query %+v mismatch:\ngot:  %+v\nwant: %+v", q, got, want)
		}
	}
	if r := store.QueryWith(StatsQuery{Range: "7d", Where: map[string]string{DimApp: "app-01"}}, false, lazySrc); !r.Partial {
		t.Fatalf("expected Partial=true when %s lacks flows, got %+v", missingDate, r)
	}

	// Verify ExportCSV produces byte-for-byte identical output.
	gotCSV := store.ExportCSV("", "", "", map[string]Source{"dev": lazySrc})
	wantCSV := store.ExportCSV("", "", "", map[string]Source{"dev": directSrc})
	if !bytes.Equal(gotCSV, wantCSV) {
		t.Fatalf("ExportCSV mismatch between lazy and direct Source")
	}
}

func TestLazySourceConcurrentQueriesRace(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	blob := buildCompactFixture(t, 10, 20, now)
	src, err := ParseCompact(blob)
	if err != nil {
		t.Fatal(err)
	}
	store := Open(filepath.Join(t.TempDir(), "local.json"))
	store.now = func() time.Time { return now }

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for iter := 0; iter < 10; iter++ {
				if i%3 == 0 {
					_ = store.QueryWith(StatsQuery{Range: "7d", Top: 10}, false, src)
				} else if i%3 == 1 {
					_ = store.QueryWith(StatsQuery{Range: "7d", Top: 10, Where: map[string]string{DimApp: "app-01"}}, false, src)
				} else {
					_ = store.ExportCSV("", "", "", map[string]Source{"dev": src})
				}
			}
		}(g)
	}
	wg.Wait()
}
