package app

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/usage"
)

func TestRemoteUsageCacheDamagedFileAndRepair(t *testing.T) {
	a, ids := newStatsTestApp(t, 1, 1, 1)
	path := filepath.Join(a.remoteUsageDir(), ids[0]+".json")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var reads int
	a.usageRemote.read = func(r io.Reader) ([]byte, error) { reads++; return io.ReadAll(r) }
	for _, bad := range [][]byte{[]byte(`{`), []byte(`{"usage":{"days":{"invalid":{}}}}`)} {
		if err := os.WriteFile(path, bad, 0600); err != nil {
			t.Fatal(err)
		}
		before := reads
		for range 3 {
			if len(a.remoteUsage()) != 0 {
				t.Fatal("damaged snapshot shown")
			}
		}
		if reads-before != 1 {
			t.Errorf("reread damaged snapshot %d times", reads-before)
		}
		entry := a.usageRemote.entries[ids[0]]
		entry.invalidUntil = time.Now().Add(-time.Second)
		a.usageRemote.entries[ids[0]] = entry
		if len(a.remoteUsage()) != 0 || reads-before != 2 {
			t.Fatal("expired negative cache did not recheck")
		}
		if err := os.WriteFile(path, good, 0600); err != nil {
			t.Fatal(err)
		}
		if len(a.remoteUsage()) != 1 {
			t.Fatal("negative cache hid repair")
		}
	}
	a.usageRemote.invalidate(ids[0])
	before := reads
	a.usageRemote.read = func(r io.Reader) ([]byte, error) {
		reads++
		if reads == before+1 {
			return nil, io.ErrUnexpectedEOF
		}
		return io.ReadAll(r)
	}
	if len(a.remoteUsage()) != 0 || len(a.remoteUsage()) != 1 {
		t.Fatal("transient read error cached")
	}
}

func TestRemoteUsageCacheHitAndEquivalence(t *testing.T) {
	a, ids := newStatsTestApp(t, 3, 7, 10)
	stats := Stats{a: a}
	ctx := context.Background()

	var readCalls, parseCalls atomic.Int64
	a.usageRemote.read = func(r io.Reader) ([]byte, error) {
		readCalls.Add(1)
		return io.ReadAll(r)
	}
	a.usageRemote.parse = func(data []byte) (usage.Source, error) {
		parseCalls.Add(1)
		return usage.ParseCompactLazy(data)
	}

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
	a.usageRemote.read = func(r io.Reader) ([]byte, error) {
		readCalls.Add(1)
		return io.ReadAll(r)
	}
	a.usageRemote.parse = func(data []byte) (usage.Source, error) {
		parseCalls.Add(1)
		return usage.ParseCompactLazy(data)
	}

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

// Atomic replacement may preserve size and timestamps (e.g. a restored vault).
func TestRemoteUsageCacheIdentityAndRegularFiles(t *testing.T) {
	a, ids := newStatsTestApp(t, 1, 1, 1)
	dir := a.remoteUsageDir()
	path := filepath.Join(dir, ids[0]+".json")
	before := a.remoteUsage()
	if len(before) != 1 || before[0].Name != "Device 1" {
		t.Fatalf("unexpected before: %+v", before)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fresh := bytes.Replace(b, []byte(`"Device 1"`), []byte(`"Device 2"`), 1)
	if bytes.Equal(b, fresh) || len(b) != len(fresh) {
		t.Fatal("invalid replacement fixture")
	}
	tmp := filepath.Join(dir, "replacement.tmp")
	if err := os.WriteFile(tmp, fresh, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	got := a.remoteUsageFor(ids)
	if len(got) != 1 || got[0].Name != "Device 2" {
		t.Fatalf("stale cached device: %+v", got)
	}
	external := filepath.Join(t.TempDir(), "valid.json")
	if err := os.WriteFile(external, fresh, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(dir, "link.json")); err == nil {
		if len(a.remoteUsageFor([]string{"link"})) != 0 || len(a.remoteUsage()) != 1 {
			t.Fatal("symlink treated as snapshot")
		}
	}
}

func TestRemoteUsageCacheBadDevicesDoNotDisplaceGoodOnes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mirror")
	if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	c := &remoteUsageCache{}
	gen := c.generation()
	for i := range maxCachedDevices {
		c.put(gen, strconv.Itoa(i), info, remoteStats{})
	}
	for i := range 2 * maxCachedDevices {
		c.store(gen, "bad"+strconv.Itoa(i), remoteUsageEntry{info: info, invalidUntil: time.Now().Add(time.Minute)})
	}
	for i := range maxCachedDevices {
		if _, ok := c.get(gen, strconv.Itoa(i), info); !ok {
			t.Fatalf("bad mirrors evicted healthy device %d", i)
		}
	}
	if len(c.entries) > 2*maxCachedDevices {
		t.Fatal("unbounded negative cache")
	}
	if _, ok := c.get(gen, "bad0", info); ok {
		t.Fatal("oldest invalid mirror retained")
	}
	if _, ok := c.get(gen, "bad"+strconv.Itoa(2*maxCachedDevices-1), info); !ok {
		t.Fatal("newest invalid mirror not cached")
	}
}

func TestRemoteUsageCacheBudgetsAndInvalidatedGeneration(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fixture")
	if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	c := &remoteUsageCache{}
	gen := c.generation()
	for i := 0; i < maxCachedDevices+1; i++ {
		c.put(gen, strconv.Itoa(i), info, remoteStats{})
	}
	if len(c.entries) != maxCachedDevices {
		t.Fatalf("count = %d", len(c.entries))
	}
	if _, ok := c.get(gen, "0", info); ok {
		t.Fatal("oldest entry retained")
	}
	if _, ok := c.get(gen, "1", info); !ok {
		t.Fatal("second entry missing")
	}
	c.put(gen, "new", info, remoteStats{})
	if _, ok := c.get(gen, "2", info); ok {
		t.Fatal("recently used entry did not survive")
	}
	if err := os.Truncate(p, maxCachedRemoteBytes/2+1); err != nil {
		t.Fatal(err)
	}
	big, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	c.put(gen, "big1", big, remoteStats{})
	c.put(gen, "big2", big, remoteStats{})
	if _, ok := c.get(gen, "big1", big); ok {
		t.Fatal("byte budget did not evict big1")
	}
	if _, ok := c.get(gen, "big2", big); !ok {
		t.Fatal("big2 missing")
	}
	c.invalidate("big2")
	c.put(gen, "big2", big, remoteStats{})
	if _, ok := c.get(c.generation(), "big2", big); ok {
		t.Fatal("stale load repopulated invalidated cache")
	}
}
