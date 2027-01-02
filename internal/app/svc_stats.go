package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/diag"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/usage"
)

// Stats is the traffic statistics page.
type Stats struct{ a *App }

// Query totals the traffic of a range of days, and ranks what carried it,
// for the devices of the query: this one when it names none, else those of
// the sync vault it names by ID.
func (s Stats) Query(ctx context.Context, q usage.StatsQuery) (usage.StatsReport, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return usage.StatsReport{}, err
	}
	local, others := s.a.statsSources(q.Devices)
	srcs := make([]usage.Source, 0, len(others))
	for _, r := range others {
		srcs = append(srcs, r.days)
	}
	return s.a.usage.QueryWith(q, local, srcs...), nil
}

// statsSources splits the devices of a query into this one and the others'
// statistics that came through sync.
func (a *App) statsSources(ids []string) (bool, []remoteStats) {
	me := a.syncer.deviceID()
	if len(ids) == 0 {
		return true, nil
	}
	local := false
	seen := map[string]bool{}
	var want []string
	for _, id := range ids {
		if id == me || id == "" {
			local = true
			continue
		}
		if !seen[id] {
			seen[id] = true
			want = append(want, id)
		}
	}
	if len(want) == 0 {
		return local, nil
	}
	return local, a.remoteUsageFor(want)
}

// StatsDevice is a device whose statistics can be shown.
type StatsDevice struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	OS      string    `json:"os"`
	This    bool      `json:"this"`
	Updated time.Time `json:"updated,omitzero"`
}

// Devices lists the devices with statistics: this one, and those whose
// statistics came through sync.
func (s Stats) Devices(ctx context.Context) ([]StatsDevice, error) {
	out := []StatsDevice{{ID: s.a.syncer.deviceID(), Name: s.a.syncer.deviceName(), OS: currentOS(), This: true}}
	names := s.a.syncer.deviceNames()
	for _, r := range s.a.remoteUsage() {
		name := r.Name
		if n := names[r.id]; n != "" {
			name = n
		}
		out = append(out, StatsDevice{ID: r.id, Name: name, OS: r.OS, Updated: r.Updated})
	}
	return out, nil
}

func currentOS() string { return runtime.GOOS }

// Clear forgets the statistics.
func (s Stats) Clear(ctx context.Context) error {
	if err := s.a.waitReady(ctx); err != nil {
		return err
	}
	o := &s.a.usageOut
	o.mu.Lock()
	o.data = nil
	err := s.a.usage.Clear()
	o.mu.Unlock()
	if err == nil {
		s.a.syncer.categoryChanged("stats")
	}
	return err
}

// Export saves the statistics of a range to a file: "csv" for a
// spreadsheet, of the devices given (as Query takes them), or "json" of
// this device, to import elsewhere. From and To are dates, "" for no
// bound. It returns the path, "" when the user cancelled.
func (s Stats) Export(ctx context.Context, format, from, to string, devices []string) (string, error) {
	var data []byte
	ext := "json"
	if format == "csv" {
		local, others := s.a.statsSources(devices)
		me := ""
		if local {
			me = s.a.syncer.deviceName()
		}
		names := s.a.syncer.deviceNames()
		bySource := map[string]usage.Source{}
		for _, r := range others {
			name := r.Name
			if n := names[r.id]; n != "" {
				name = n
			}
			bySource[name] = r.days
		}
		data, ext = s.a.usage.ExportCSV(from, to, me, bySource), "csv"
	} else {
		data = s.a.usage.Export(from, to, s.a.syncer.deviceName())
	}
	name := "MyGO-Clash-traffic-" + time.Now().Format("20060102") + "." + ext
	path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{Parent: mygo.CallerWindow(ctx), DefaultPath: name})
	if err != nil || path == "" {
		return "", err
	}
	return path, secure.WriteFileAtomic(path, data, 0o600)
}

// Import adds the statistics of a file Export wrote, and returns how many
// days it read; 0 when the user cancelled.
func (s Stats) Import(ctx context.Context) (int, error) {
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{Parent: mygo.CallerWindow(ctx), Filters: []mygo.FileFilter{{Name: "MyGO-Clash traffic", Extensions: []string{"json"}}}})
	if err != nil || len(paths) == 0 {
		return 0, err
	}
	f, err := os.Open(paths[0])
	if err != nil {
		return 0, err
	}
	defer f.Close()
	data, err := readStatsFile(f, usage.MaxImportBytes)
	if err != nil {
		return 0, err
	}
	return s.importData(data)
}

func readStatsFile(f *os.File, limit int64) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid or oversized statistics file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) != info.Size() {
		return nil, errors.New("statistics file changed during read")
	}
	return data, err
}

func (s Stats) importData(data []byte) (int, error) {
	o := &s.a.usageOut
	o.mu.Lock()
	n, err := s.a.usage.Import(data)
	if err != nil {
		o.mu.Unlock()
		return 0, errors.New(tr(s.a, "statsImportBad"))
	}
	if n > 0 {
		o.data = nil
		err = s.a.usage.Flush()
	}
	o.mu.Unlock()
	if n > 0 && err == nil {
		s.a.syncer.categoryChanged("stats")
	}
	return n, err
}

// Closed returns a page of the connections that closed, the latest first.
func (s Stats) Closed(ctx context.Context, q usage.ClosedQuery) (usage.ClosedPage, error) {
	return s.a.usage.Closed(q), nil
}

// ClearClosed forgets the connections that closed.
func (s Stats) ClearClosed(ctx context.Context) error { return s.a.usage.ClearClosed() }

// ---- Options ----

// applyStatsOptions gives the store the settings' retention and
// exclusions.
func (a *App) applyStatsOptions(st config.Settings) {
	o := &a.usageOut
	o.mu.Lock()
	defer o.mu.Unlock()
	o.data = nil // a shorter retention can invalidate today's cached snapshot
	a.usage.SetOptions(usage.Options{Keep: st.Stats.KeepDays, Exclude: statsExclude(st.Stats, a.geo.isFake), Country: a.geo.lookup, IsFakeIP: a.geo.isFake})
}

// statsExclude matches the connections the settings leave out of the
// statistics, nil when none.
func statsExclude(st config.Stats, fake func(netip.Addr) bool) func(c *coreapi.Connection) bool {
	var domains, procs []string
	var prefixes []netip.Prefix
	for _, p := range st.Exclude {
		p = strings.ToLower(strings.TrimSpace(p))
		switch {
		case strings.HasPrefix(p, "process:"):
			if n := strings.TrimSpace(strings.TrimPrefix(p, "process:")); n != "" {
				procs = append(procs, n)
			}
		default:
			if pr, err := netip.ParsePrefix(p); err == nil {
				prefixes = append(prefixes, pr.Masked())
			} else if ip, err := netip.ParseAddr(p); err == nil {
				prefixes = append(prefixes, netip.PrefixFrom(ip, ip.BitLen()))
			} else if d := strings.Trim(strings.TrimPrefix(p, "*."), "."); d != "" {
				domains = append(domains, d)
			}
		}
	}
	explicit := len(prefixes)
	if st.ExcludeLocal {
		for _, c := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128", "fd7a:115c:a1e0::/48"} {
			prefixes = append(prefixes, netip.MustParsePrefix(c))
		}
		domains = append(domains, "local", "lan", "ts.net", "localhost")
	}
	if len(domains)+len(procs)+len(prefixes) == 0 {
		return nil
	}
	return func(c *coreapi.Connection) bool {
		host := strings.ToLower(strings.TrimSuffix(c.Metadata.Host, "."))
		if host == "" {
			host = strings.ToLower(c.Metadata.SniffHost)
		}
		for _, d := range domains {
			if host == d || strings.HasSuffix(host, "."+d) {
				return true
			}
		}
		if ip, err := netip.ParseAddr(c.Metadata.DestinationIP); err == nil {
			ip = ip.Unmap()
			for i, p := range prefixes {
				if p.Contains(ip) && (i < explicit || !fake(ip)) {
					return true
				}
			}
		}
		proc := strings.ToLower(c.Metadata.Process)
		for _, p := range procs {
			if proc == p || strings.TrimSuffix(proc, ".exe") == strings.TrimSuffix(p, ".exe") {
				return true
			}
		}
		return false
	}
}

// ---- Countries ----

// collectUsage owns the cache, including the callbacks during Observe. No
// domain names leave the snapshot, even for DIRECT or fake-IP connections.
type geoCache struct {
	a      *App
	v4, v6 netip.Prefix
	m      map[netip.Addr]string
	fifo   []netip.Addr
	next   int
}

const geoCapacity = 20000

func newGeoCache(a *App) *geoCache {
	return &geoCache{a: a, m: make(map[netip.Addr]string)}
}

func (g *geoCache) lookup(ip string) string {
	addr, _ := netip.ParseAddr(ip)
	return g.m[addr]
}

func (g *geoCache) isFake(ip netip.Addr) bool {
	return g.v4.Contains(ip) || g.v6.Contains(ip)
}

func (g *geoCache) remember(ip netip.Addr, cc string) {
	if len(g.fifo) < geoCapacity {
		g.fifo = append(g.fifo, ip)
	} else {
		delete(g.m, g.fifo[g.next])
		g.fifo[g.next] = ip
		g.next = (g.next + 1) % geoCapacity
	}
	g.m[ip] = cc
}

func (g *geoCache) prepare(snap coreapi.Connections) {
	g.v4, g.v6 = netip.Prefix{}, netip.Prefix{}
	if rt := g.a.runtimeConfig(); rt != nil {
		dns := rt.Core.Map("dns")
		enabled, set := dns.Bool("enable")
		mode := dns.String("enhanced-mode")
		if (!set || enabled) && (mode == "" || strings.EqualFold(mode, "fake-ip")) {
			if s := dns.String("fake-ip-range"); s != "" {
				g.v4, _ = netip.ParsePrefix(s)
			}
			if s := dns.String("fake-ip-range6"); s != "" {
				g.v6, _ = netip.ParsePrefix(s)
			}
		}
	}
	c := g.a.core.Client()
	if c != nil {
		g.populate(g.a.ctx, snap, c.GeoIP)
	}
}

// The core reads only its local MMDB, up to 512 addresses per call. Keep
// the IPC wait bounded and retry failed batches on a later snapshot.
func (g *geoCache) populate(parent context.Context, snap coreapi.Connections, query func(context.Context, []string) (map[string]string, error)) {
	var want []string
	var pending map[netip.Addr]struct{}
	for i := range snap.Connections {
		_, ip := usage.CountryTarget(&snap.Connections[i], g.isFake)
		if !ip.IsValid() {
			continue
		}
		if _, ok := g.m[ip]; ok {
			continue
		}
		if _, ok := pending[ip]; ok {
			continue
		}
		if pending == nil {
			pending = make(map[netip.Addr]struct{})
		}
		pending[ip] = struct{}{}
		want = append(want, ip.String())
		if len(want) == 512 {
			break
		}
	}
	if len(want) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 200*time.Millisecond)
	defer cancel()
	codes, err := query(ctx, want)
	if err != nil {
		return
	}
	for _, s := range want {
		ip, _ := netip.ParseAddr(s)
		g.remember(ip, codes[s])
	}
}

// ---- Statistics of the other devices, through sync ----

// remoteStats is the statistics of another device of the vault.
type remoteStats struct {
	id      string
	days    usage.Source
	Name    string          `json:"name"`
	OS      string          `json:"os"`
	Updated time.Time       `json:"updated"`
	Usage   json.RawMessage `json:"usage"`
}

func (a *App) remoteUsageDir() string { return filepath.Join(a.dirs.Sync, "usage") }

// Charge both raw bytes and an estimate of the materialized maps. Neither
// limit is a hard ceiling on Go heap or concurrent query allocations.
const (
	maxCachedDevices           = 32
	maxCachedRemoteBytes int64 = usage.MaxCompactBytes
	maxCachedUsageCost   int64 = 96 << 20
)

type remoteUsageEntry struct {
	info         os.FileInfo
	used         uint64
	stats        remoteStats
	invalidUntil time.Time // only stable, completely read files that failed parsing
}

func (e remoteUsageEntry) retainedBytes() int64 {
	if !e.invalidUntil.IsZero() {
		return 0
	}
	return e.info.Size()
}

type remoteUsageCache struct {
	mu         sync.Mutex
	gen, clock uint64
	entries    map[string]remoteUsageEntry
	// Optional per-App test instrumentation, assigned before use.
	read  func(io.Reader) ([]byte, error)
	parse func([]byte) (usage.Source, error)
}

func (c *remoteUsageCache) generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

func sameRemoteFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && a.Mode().IsRegular() && b.Mode().IsRegular() &&
		a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && os.SameFile(a, b)
}

func (c *remoteUsageCache) get(gen uint64, id string, info os.FileInfo) (remoteUsageEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if c.gen != gen || !ok || !sameRemoteFile(e.info, info) || (!e.invalidUntil.IsZero() && !time.Now().Before(e.invalidUntil)) {
		return remoteUsageEntry{}, false
	}
	c.clock++
	e.used = c.clock
	c.entries[id] = e
	return e, true
}

func (c *remoteUsageCache) put(gen uint64, id string, info os.FileInfo, stats remoteStats) {
	c.store(gen, id, remoteUsageEntry{info: info, stats: stats})
}

func (c *remoteUsageCache) store(gen uint64, id string, entry remoteUsageEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return
	}
	delete(c.entries, id)
	if entry.info.Size() > maxCachedRemoteBytes {
		return
	}
	if c.entries == nil {
		c.entries = map[string]remoteUsageEntry{}
	}
	total := entry.retainedBytes()
	cost := entry.stats.days.CacheCost()
	if total+cost > maxCachedUsageCost {
		return
	}
	// Bound the two LRUs independently: malformed mirrors use only
	// metadata and must never evict successfully decoded devices.
	decoded := entry.invalidUntil.IsZero()
	peers := 0
	for _, e := range c.entries {
		if e.invalidUntil.IsZero() != decoded {
			continue
		}
		peers++
		total += e.retainedBytes()
		cost += e.stats.days.CacheCost()
	}
	for peers >= maxCachedDevices || total > maxCachedRemoteBytes || total+cost > maxCachedUsageCost {
		var victim string
		var oldest uint64
		first := true
		for k, e := range c.entries {
			if e.invalidUntil.IsZero() != decoded {
				continue
			}
			if first || e.used < oldest {
				victim, oldest, first = k, e.used, false
			}
		}
		total -= c.entries[victim].retainedBytes()
		cost -= c.entries[victim].stats.days.CacheCost()
		delete(c.entries, victim)
		peers--
	}
	c.clock++
	entry.used = c.clock
	c.entries[id] = entry
}

func (c *remoteUsageCache) prune(gen uint64, present map[string]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return
	}
	for id := range c.entries {
		if !present[id] {
			delete(c.entries, id)
		}
	}
}

func (c *remoteUsageCache) invalidate(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	delete(c.entries, id)
}

func (c *remoteUsageCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.entries = nil
}

func (a *App) loadRemoteUsageEntry(gen uint64, id, dir, name string, info os.FileInfo) (remoteStats, bool) {
	if info.Size() > maxCachedRemoteBytes {
		return remoteStats{}, false
	}
	if entry, ok := a.usageRemote.get(gen, id, info); ok {
		return entry.stats, entry.invalidUntil.IsZero()
	}
	f, err := os.OpenInRoot(dir, name)
	if err != nil {
		return remoteStats{}, false
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !sameRemoteFile(info, before) {
		return remoteStats{}, false
	}
	read := a.usageRemote.read
	if read == nil {
		read = io.ReadAll
	}
	data, err := read(io.LimitReader(f, before.Size()+1))
	if err != nil {
		return remoteStats{}, false
	}
	after, err := f.Stat()
	if err != nil || !sameRemoteFile(before, after) || int64(len(data)) != before.Size() {
		return remoteStats{}, false
	}
	// A replacement invalidates this immediately. Retry even same-size,
	// in-place repairs with a preserved timestamp after a short interval.
	invalid := func() (remoteStats, bool) {
		a.usageRemote.store(gen, id, remoteUsageEntry{info: before, invalidUntil: time.Now().Add(time.Minute)})
		return remoteStats{}, false
	}
	var r remoteStats
	if json.Unmarshal(data, &r) != nil {
		return invalid()
	}
	parse := a.usageRemote.parse
	if parse == nil {
		parse = usage.ParseCompactLazy
	}
	days, err := parse(r.Usage)
	if err != nil {
		return invalid()
	}
	r.id, r.days, r.Usage = id, days, nil
	a.usageRemote.put(gen, id, before, r)
	return r, true
}

// Enumerate names first so the same device cannot be selected twice via case
// aliases on case-insensitive filesystems. Unselected files are never opened.
func (a *App) remoteUsageFor(ids []string) []remoteStats {
	var want map[string]bool
	if ids != nil {
		want = make(map[string]bool, len(ids))
		for _, id := range ids {
			want[id] = true
		}
	}
	dir := a.remoteUsageDir()
	gen := a.usageRemote.generation()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			a.usageRemote.prune(gen, nil)
		}
		return nil
	}
	me := a.syncer.deviceID()
	present := make(map[string]bool, len(entries))
	var out []remoteStats
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || id == me || !e.Type().IsRegular() {
			continue
		}
		present[id] = true
		if want != nil && !want[id] {
			continue
		}
		// Windows directory enumeration can report a different file ID
		// from an open handle for the very same file. Stat the selected
		// name (without following links) before comparing it to f.Stat.
		info, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if r, ok := a.loadRemoteUsageEntry(gen, id, dir, e.Name(), info); ok {
			out = append(out, r)
		}
	}
	a.usageRemote.prune(gen, present)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (a *App) remoteUsage() []remoteStats { return a.remoteUsageFor(nil) }

// ownUsage caches the outgoing envelope, not the live statistics.
type ownUsage struct {
	mu      sync.Mutex
	day     string
	data    []byte
	updated time.Time
}

func (a *App) ownUsageSnapshot() ([]byte, time.Time, error) {
	o := &a.usageOut
	o.mu.Lock()
	defer o.mu.Unlock()
	day := time.Now().Format(time.DateOnly)
	if o.data == nil || o.day != day {
		data, updated, err := a.usage.DailyCompact(60)
		if err != nil {
			a.timeline.Record(diag.StatsProtected, diag.Detail{}, err)
			return nil, time.Time{}, err
		}
		r := remoteStats{Name: a.syncer.deviceName(), OS: currentOS(), Updated: updated, Usage: data}
		o.data, err = json.Marshal(r)
		if err != nil {
			return nil, time.Time{}, err
		}
		o.day, o.updated = day, updated
	} else if err := a.usage.SnapshotError(); err != nil {
		a.timeline.Record(diag.StatsProtected, diag.Detail{}, err)
		return nil, time.Time{}, err
	}
	return o.data, o.updated, nil
}

// readRemoteUsage returns the files of the other devices' statistics, by
// sync path.
func (a *App) readRemoteUsage() (map[string][]byte, error) {
	out := map[string][]byte{}
	entries, err := os.ReadDir(a.remoteUsageDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	me := a.syncer.deviceID()
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || id == me {
			continue
		}
		if !e.Type().IsRegular() {
			return nil, errors.New("invalid remote statistics file")
		}
		f, err := os.OpenInRoot(a.remoteUsageDir(), e.Name())
		if err != nil {
			return nil, err
		}
		data, err := readStatsFile(f, maxCachedRemoteBytes)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		if !json.Valid(data) || len(data) == 0 || data[0] != '{' {
			return nil, errors.New("invalid remote statistics")
		}
		out[usagePrefix+id] = data
	}
	return out, nil
}

// clearRemoteUsage forgets the other devices' statistics, when this one
// leaves their vault.
func (a *App) clearRemoteUsage() {
	if err := os.RemoveAll(a.remoteUsageDir()); err != nil {
		log.Printf("forget the statistics of the other devices: %v", err)
	}
	a.usageRemote.clear()
}

func validateRemoteUsage(id string, data []byte) error {
	if id == "" || strings.ContainsAny(id, `/\.:`) || !filepath.IsLocal(id+".json") {
		return fmt.Errorf("invalid device %q", id)
	}
	if data == nil {
		return nil
	}
	if len(data) > usage.MaxCompactBytes {
		return errors.New("remote statistics exceed the snapshot limit")
	}
	var r remoteStats
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	if len(r.Usage) == 0 || r.Usage[0] != '{' {
		return errors.New("invalid remote statistics")
	}
	_, err := usage.ParseCompactLazy(r.Usage)
	return err
}

// writeRemoteUsage keeps another device's statistics from sync; nil
// deletes them.
func (a *App) writeRemoteUsage(id string, data []byte) error {
	if err := validateRemoteUsage(id, data); err != nil {
		return err
	}
	path := filepath.Join(a.remoteUsageDir(), id+".json")
	if data == nil {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		a.usageRemote.invalidate(id)
		return nil
	}
	if err := secure.WriteFileAtomic(path, data, 0o600); err != nil {
		log.Printf("keep the statistics of %s: %v", id, err)
		return err
	}
	a.usageRemote.invalidate(id)
	return nil
}
