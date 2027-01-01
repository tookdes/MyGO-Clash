package app

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/paths"
	"github.com/mygo-clash/mygo-clash/internal/usage"
)

func buildRemoteDeviceEnvelope(tb testing.TB, name, osName string, daysCount, flowsPerDay int, end time.Time) []byte {
	tb.Helper()
	// Build compact usage JSON directly using a temporary usage.Store for realistic
	// multi-day, multi-flow payloads matching DailyCompact(60) format.
	rawDays := make(map[string]*usage.Day, daysCount)
	rawFlows := make(map[string]json.RawMessage, daysCount)
	for dIdx := 0; dIdx < daysCount; dIdx++ {
		date := end.AddDate(0, 0, -dIdx).Format(time.DateOnly)
		d := &usage.Day{
			Apps:      map[string]usage.Entry{},
			Sites:     map[string]usage.Entry{},
			Nodes:     map[string]usage.Entry{},
			Rules:     map[string]usage.Entry{},
			Policies:  map[string]usage.Entry{},
			Countries: map[string]usage.Entry{},
		}
		rows := make([][]any, 0, flowsPerDay)
		for i := 0; i < flowsPerDay; i++ {
			app := fmt.Sprintf("app-%02d", i%20)
			site := fmt.Sprintf("site-%03d.example.com", i%50)
			node := fmt.Sprintf("node-%02d", i%10)
			rule := "DomainSuffix"
			policy := "Proxy"
			country := "US"
			hour := i % 24
			up := int64(100 + i)
			down := int64(1000 + i*10)
			conns := int64(1)
			d.Up += up
			d.Down += down
			d.Conns += conns
			d.Hours[hour].Up += up
			d.Hours[hour].Down += down
			d.Hours[hour].Conns += conns
			bump := func(m map[string]usage.Entry, k string) {
				e := m[k]
				e.Up += up
				e.Down += down
				e.Conns += conns
				m[k] = e
			}
			bump(d.Apps, app)
			bump(d.Sites, site)
			bump(d.Nodes, node)
			bump(d.Rules, rule)
			bump(d.Policies, policy)
			bump(d.Countries, country)
			rows = append(rows, []any{app, site, node, rule, policy, country, hour, up, down, conns})
		}
		rawDays[date] = d
		flowJSON, err := json.Marshal(struct {
			Rows [][]any `json:"rows"`
		}{Rows: rows})
		if err != nil {
			tb.Fatal(err)
		}
		rawFlows[date] = flowJSON
	}
	compactJSON, err := json.Marshal(struct {
		Days  map[string]*usage.Day      `json:"days"`
		Flows map[string]json.RawMessage `json:"flows"`
	}{Days: rawDays, Flows: rawFlows})
	if err != nil {
		tb.Fatal(err)
	}
	env, err := json.Marshal(remoteStats{
		Name:    name,
		OS:      osName,
		Updated: end.UTC().Truncate(time.Hour),
		Usage:   compactJSON,
	})
	if err != nil {
		tb.Fatal(err)
	}
	return env
}

func newStatsTestApp(tb testing.TB, deviceCount, daysCount, flowsPerDay int) (*App, []string) {
	tb.Helper()
	dir := tb.TempDir()
	ready := make(chan struct{})
	close(ready)
	store := usage.Open(filepath.Join(dir, "usage.json"))
	store.Observe(coreapi.Connections{})
	a := &App{
		dirs:   paths.Dirs{Sync: filepath.Join(dir, "sync")},
		ready:  ready,
		usage:  store,
		syncer: &syncer{state: &cloudsync.State{DeviceID: "local-dev"}},
	}
	now := time.Now()
	ids := make([]string, 0, deviceCount)
	for i := 0; i < deviceCount; i++ {
		id := fmt.Sprintf("dev-%d", i+1)
		env := buildRemoteDeviceEnvelope(tb, fmt.Sprintf("Device %d", i+1), "darwin", daysCount, flowsPerDay, now)
		if err := a.writeRemoteUsage(id, env); err != nil {
			tb.Fatal(err)
		}
		ids = append(ids, id)
	}
	return a, ids
}

// BenchmarkStatsMultiDevice measures Stats.Devices and Stats.Query on
// 5 synced devices x 31 days x 400 flows per day.
func BenchmarkStatsMultiDevice(b *testing.B) {
	a, ids := newStatsTestApp(b, 5, 31, 400)
	stats := Stats{a: a}
	ctx := context.Background()

	b.Run("Devices_5dev_31d_400f", func(b *testing.B) {
		// Warm up once so steady-state repeated calls are measured.
		if _, err := stats.Devices(ctx); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := stats.Devices(ctx); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("QueryDefault_5dev_31d_400f", func(b *testing.B) {
		q := usage.StatsQuery{Range: "7d", Top: 10, Devices: ids}
		if _, err := stats.Query(ctx, q); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := stats.Query(ctx, q); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("QueryWhere7d_5dev_31d_400f", func(b *testing.B) {
		q := usage.StatsQuery{Range: "7d", Top: 10, Devices: ids, Where: map[string]string{usage.DimApp: "app-01"}}
		if _, err := stats.Query(ctx, q); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := stats.Query(ctx, q); err != nil {
				b.Fatal(err)
			}
		}
	})
}
