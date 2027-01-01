package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/usage"
)

func TestRemoteUsageCacheHitAndEquivalence(t *testing.T) {
	a, ids := newStatsTestApp(t, 3, 7, 10)
	stats := Stats{a: a}
	ctx := context.Background()

	var readCalls, parseCalls atomic.Int64
	origRead := readRemoteUsageFile
	origParse := parseRemoteCompact
	readRemoteUsageFile = func(name string) ([]byte, error) {
		readCalls.Add(1)
		return origRead(name)
	}
	parseRemoteCompact = func(data []byte) (usage.Source, error) {
		parseCalls.Add(1)
		return origParse(data)
	}
	t.Cleanup(func() {
		readRemoteUsageFile = origRead
		parseRemoteCompact = origParse
	})

	// First Stats.Devices reads and parses each of the 3 remote device files once.
	devs1, err := stats.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs1) != 4 { // local + 3 remote
		t.Fatalf("devices len = %d, want 4", len(devs1))
	}
	if readCalls.Load() != 3 || parseCalls.Load() != 3 {
		t.Fatalf("initial Devices: reads=%d parses=%d, want 3/3", readCalls.Load(), parseCalls.Load())
	}

	// Repeated Stats.Devices, Stats.Query (default + Where), and ExportCSV must
	// perform zero additional os.ReadFile and zero usage.ParseCompact calls.
	devs2, err := stats.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(devs1, devs2) {
		t.Fatalf("repeated Devices mismatch:\nfirst:  %+v\nsecond: %+v", devs1, devs2)
	}

	qDefault := usage.StatsQuery{Range: "7d", Top: 10, Devices: ids}
	r1, err := stats.Query(ctx, qDefault)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := stats.Query(ctx, qDefault)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r1, r2) {
		t.Fatalf("repeated default Query mismatch:\nfirst:  %+v\nsecond: %+v", r1, r2)
	}

	qWhere := usage.StatsQuery{Range: "7d", Top: 10, Devices: ids, Where: map[string]string{usage.DimApp: "app-01"}}
	rw1, err := stats.Query(ctx, qWhere)
	if err != nil {
		t.Fatal(err)
	}
	rw2, err := stats.Query(ctx, qWhere)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rw1, rw2) {
		t.Fatalf("repeated Where Query mismatch:\nfirst:  %+v\nsecond: %+v", rw1, rw2)
	}

	// ExportCSV path via statsSources also reuses cached remoteStats.
	local, others := a.statsSources(ids)
	bySource := map[string]usage.Source{}
	for _, r := range others {
		bySource[r.Name] = r.days
	}
	csv1 := a.usage.ExportCSV("", "", "", bySource)
	if local || len(others) != 3 || len(csv1) == 0 {
		t.Fatalf("unexpected export sources: local=%v len=%d csvLen=%d", local, len(others), len(csv1))
	}

	if readCalls.Load() != 3 || parseCalls.Load() != 3 {
		t.Fatalf("repeated calls re-read/re-parsed files: reads=%d parses=%d, want 3/3", readCalls.Load(), parseCalls.Load())
	}

	// Compare outputs against a cold (uncached) App reading the exact same sync directory.
	cold := &App{
		dirs:   a.dirs,
		ready:  a.ready,
		usage:  a.usage,
		syncer: a.syncer,
	}
	coldStats := Stats{a: cold}
	coldDevs, err := coldStats.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(devs1, coldDevs) {
		t.Fatalf("cached vs cold Devices mismatch:\ncached: %+v\ncold:   %+v", devs1, coldDevs)
	}
	coldDefault, err := coldStats.Query(ctx, qDefault)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r1, coldDefault) {
		t.Fatalf("cached vs cold default Query mismatch:\ncached: %+v\ncold:   %+v", r1, coldDefault)
	}
	coldWhere, err := coldStats.Query(ctx, qWhere)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rw1, coldWhere) {
		t.Fatalf("cached vs cold Where Query mismatch:\ncached: %+v\ncold:   %+v", rw1, coldWhere)
	}
	_, coldOthers := cold.statsSources(ids)
	coldBySource := map[string]usage.Source{}
	for _, r := range coldOthers {
		coldBySource[r.Name] = r.days
	}
	csvCold := cold.usage.ExportCSV("", "", "", coldBySource)
	if !bytes.Equal(csv1, csvCold) {
		t.Fatal("cached vs cold ExportCSV mismatch")
	}
}

func TestStatsSourcesLoadsOnlyRequestedDevices(t *testing.T) {
	a, ids := newStatsTestApp(t, 5, 3, 5)
	stats := Stats{a: a}
	ctx := context.Background()

	var readCalls, parseCalls atomic.Int64
	origRead := readRemoteUsageFile
	origParse := parseRemoteCompact
	readRemoteUsageFile = func(name string) ([]byte, error) {
		readCalls.Add(1)
		return origRead(name)
	}
	parseRemoteCompact = func(data []byte) (usage.Source, error) {
		parseCalls.Add(1)
		return origParse(data)
	}
	t.Cleanup(func() {
		readRemoteUsageFile = origRead
		parseRemoteCompact = origParse
	})

	// Querying only local device should not read any remote device files.
	if _, err := stats.Query(ctx, usage.StatsQuery{Range: "today", Devices: []string{a.syncer.deviceID()}}); err != nil {
		t.Fatal(err)
	}
	if readCalls.Load() != 0 || parseCalls.Load() != 0 {
		t.Fatalf("local-only query read=%d parse=%d, want 0/0", readCalls.Load(), parseCalls.Load())
	}

	// Querying 1 remote device (with duplicate ID) should read and parse only that 1 file.
	if _, err := stats.Query(ctx, usage.StatsQuery{Range: "today", Devices: []string{ids[2], ids[2]}}); err != nil {
		t.Fatal(err)
	}
	if readCalls.Load() != 1 || parseCalls.Load() != 1 {
		t.Fatalf("single-device query read=%d parse=%d, want 1/1", readCalls.Load(), parseCalls.Load())
	}

	// Querying the same device again hits cache (0 new reads/parses).
	if _, err := stats.Query(ctx, usage.StatsQuery{Range: "7d", Devices: []string{ids[2]}}); err != nil {
		t.Fatal(err)
	}
	if readCalls.Load() != 1 || parseCalls.Load() != 1 {
		t.Fatalf("repeat single-device query read=%d parse=%d, want 1/1", readCalls.Load(), parseCalls.Load())
	}
}

func TestRemoteUsageCacheInvalidation(t *testing.T) {
	a, ids := newStatsTestApp(t, 2, 3, 5)
	stats := Stats{a: a}
	ctx := context.Background()

	// Prime cache.
	devs, err := stats.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 3 {
		t.Fatalf("initial devices = %d, want 3", len(devs))
	}
	qDev1 := usage.StatsQuery{Range: "7d", Devices: []string{ids[0]}}
	rBefore, err := stats.Query(ctx, qDev1)
	if err != nil {
		t.Fatal(err)
	}

	// 1. writeRemoteUsage with updated data immediately updates Devices & Query.
	updatedEnv := buildRemoteDeviceEnvelope(t, "Device 1 Renamed", "linux", 3, 12, time.Now())
	if err := a.writeRemoteUsage(ids[0], updatedEnv); err != nil {
		t.Fatal(err)
	}
	devs, err = stats.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundRenamed := false
	for _, d := range devs {
		if d.ID == ids[0] && d.Name == "Device 1 Renamed" && d.OS == "linux" {
			foundRenamed = true
		}
	}
	if !foundRenamed {
		t.Fatalf("updated device metadata not reflected immediately: %+v", devs)
	}
	rAfter, err := stats.Query(ctx, qDev1)
	if err != nil {
		t.Fatal(err)
	}
	if rAfter.Down <= rBefore.Down {
		t.Fatalf("expected updated Down > %d, got %d", rBefore.Down, rAfter.Down)
	}

	// 2. External file replacement on disk (different size/modTime) updates immediately.
	extEnv := buildRemoteDeviceEnvelope(t, "Device 1 External", "windows", 3, 20, time.Now())
	p := filepath.Join(a.remoteUsageDir(), ids[0]+".json")
	if err := os.WriteFile(p, extEnv, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(5 * time.Second)
	if err := os.Chtimes(p, future, future); err != nil {
		t.Fatal(err)
	}
	rExt, err := stats.Query(ctx, qDev1)
	if err != nil {
		t.Fatal(err)
	}
	if rExt.Down <= rAfter.Down {
		t.Fatalf("external disk replacement not reflected: before=%d after=%d", rAfter.Down, rExt.Down)
	}

	// 3. writeRemoteUsage(id, nil) deletes device and invalidates cache immediately.
	if err := a.writeRemoteUsage(ids[0], nil); err != nil {
		t.Fatal(err)
	}
	devs, err = stats.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 2 { // local + dev-2 only
		t.Fatalf("after deleting dev-1, devices = %+v", devs)
	}
	rDeleted, err := stats.Query(ctx, qDev1)
	if err != nil {
		t.Fatal(err)
	}
	if rDeleted.Down != 0 || rDeleted.Up != 0 {
		t.Fatalf("deleted device still returned traffic: %+v", rDeleted)
	}

	// 4. clearRemoteUsage drops all cached remote devices immediately.
	a.clearRemoteUsage()
	devs, err = stats.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || !devs[0].This {
		t.Fatalf("after clearRemoteUsage, devices = %+v", devs)
	}
	rCleared, err := stats.Query(ctx, usage.StatsQuery{Range: "7d", Devices: ids})
	if err != nil {
		t.Fatal(err)
	}
	if rCleared.Down != 0 || rCleared.Up != 0 {
		t.Fatalf("after clearRemoteUsage, query still returned traffic: %+v", rCleared)
	}
}

func TestRemoteUsageCacheConcurrentAccessRace(t *testing.T) {
	a, ids := newStatsTestApp(t, 4, 7, 20)
	stats := Stats{a: a}
	ctx := context.Background()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for iter := 0; iter < 15; iter++ {
				switch i % 4 {
				case 0:
					_, _ = stats.Devices(ctx)
				case 1:
					_, _ = stats.Query(ctx, usage.StatsQuery{Range: "7d", Top: 10, Devices: ids})
				case 2:
					_, _ = stats.Query(ctx, usage.StatsQuery{Range: "7d", Top: 10, Devices: ids, Where: map[string]string{usage.DimApp: "app-01"}})
				case 3:
					_, others := a.statsSources(ids[:2])
					bySource := map[string]usage.Source{}
					for _, r := range others {
						bySource[r.Name] = r.days
					}
					_ = a.usage.ExportCSV("", "", "", bySource)
				}
			}
		}(g)
	}
	wg.Wait()
}
