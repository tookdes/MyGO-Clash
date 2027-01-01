package usage

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func buildCompactFixture(tb testing.TB, daysCount, flowsPerDay int, end time.Time) []byte {
	tb.Helper()
	s := Open(filepath.Join(tb.TempDir(), "usage.json"))
	s.now = func() time.Time { return end }
	for dIdx := 0; dIdx < daysCount; dIdx++ {
		date := end.AddDate(0, 0, -dIdx).Format(dateFormat)
		d := newDay()
		f := s.flowsFor(date)
		for i := 0; i < flowsPerDay; i++ {
			app := fmt.Sprintf("app-%02d", i%20)
			site := fmt.Sprintf("site-%03d.example.com", i%50)
			node := fmt.Sprintf("node-%02d", i%10)
			rule := "DomainSuffix"
			policy := "Proxy"
			country := "US"
			hour := int8(i % 24)
			e := Entry{Up: int64(100 + i), Down: int64(1000 + i*10), Conns: 1}
			d.Entry.addEntry(e)
			d.Hours[hour].addEntry(e)
			d.Apps[app] = addEntryVal(d.Apps[app], e)
			d.Sites[site] = addEntryVal(d.Sites[site], e)
			d.Nodes[node] = addEntryVal(d.Nodes[node], e)
			d.Rules[rule] = addEntryVal(d.Rules[rule], e)
			d.Policies[policy] = addEntryVal(d.Policies[policy], e)
			d.Countries[country] = addEntryVal(d.Countries[country], e)
			f.add(flowKey{
				App:     app,
				Site:    site,
				Node:    node,
				Rule:    rule,
				Policy:  policy,
				Country: country,
				Hour:    hour,
			}, e)
		}
		s.days[date] = d
	}
	return s.Compact(60)
}

func addEntryVal(cur, add Entry) Entry {
	cur.addEntry(add)
	return cur
}

// BenchmarkParseCompactAndQuery measures ParseCompact + multi-device QueryWith
// on 5 devices x 31 days x 400 flows per day.
func BenchmarkParseCompactAndQuery(b *testing.B) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	const devices = 5
	blobs := make([][]byte, devices)
	for i := 0; i < devices; i++ {
		blobs[i] = buildCompactFixture(b, compactFlowDays, compactFlows, now)
	}
	store := Open(filepath.Join(b.TempDir(), "local.json"))
	store.now = func() time.Time { return now }

	b.Run("ParseCompact_5dev_31d_400f", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for _, data := range blobs {
				if _, err := ParseCompactLazy(data); err != nil {
					b.Fatal(err)
				}
			}
		}
	})

	b.Run("ParseAndQueryDefault_5dev_31d_400f", func(b *testing.B) {
		q := StatsQuery{Range: "7d", Top: 10}
		b.ReportAllocs()
		for b.Loop() {
			srcs := make([]Source, devices)
			for i, data := range blobs {
				src, err := ParseCompactLazy(data)
				if err != nil {
					b.Fatal(err)
				}
				srcs[i] = src
			}
			_ = store.QueryWith(q, false, srcs...)
		}
	})

	b.Run("ParseAndQueryWhere7d_5dev_31d_400f", func(b *testing.B) {
		q := StatsQuery{Range: "7d", Top: 10, Where: map[string]string{DimApp: "app-01"}}
		b.ReportAllocs()
		for b.Loop() {
			srcs := make([]Source, devices)
			for i, data := range blobs {
				src, err := ParseCompactLazy(data)
				if err != nil {
					b.Fatal(err)
				}
				srcs[i] = src
			}
			_ = store.QueryWith(q, false, srcs...)
		}
	})
}
