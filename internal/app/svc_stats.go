package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	defer o.mu.Unlock()
	o.data = nil
	return s.a.usage.Clear()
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
	data, err := os.ReadFile(paths[0])
	if err != nil {
		return 0, err
	}
	n, err := s.a.usage.Import(data)
	if err != nil {
		return 0, errors.New(tr(s.a, "statsImportBad"))
	}
	return n, s.a.usage.Flush()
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
	a.usage.SetOptions(usage.Options{Keep: st.Stats.KeepDays, Exclude: statsExclude(st.Stats), Country: a.geo.lookup, HostCountry: a.geo.lookupHost})
}

// statsExclude matches the connections the settings leave out of the
// statistics, nil when none.
func statsExclude(st config.Stats) func(c *coreapi.Connection) bool {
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
			for _, p := range prefixes {
				if p.Contains(ip) {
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

// geoCache remembers the countries of addresses, which the core looks up
// in its GeoIP database, and of host names without an address of their
// own (fake-ip DNS), which the core's resolver resolves first.
type geoCache struct {
	a     *App
	mu    sync.Mutex
	m     map[string]string // address: country
	hosts map[string]string // host: address
}

func newGeoCache(a *App) *geoCache {
	return &geoCache{a: a, m: map[string]string{}, hosts: map[string]string{}}
}

// lookup is the country of an address that prepare looked up.
func (g *geoCache) lookup(ip string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.m[ip]
}

// lookupHost is the country of a host that prepare resolved.
func (g *geoCache) lookupHost(host string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.m[g.hosts[strings.ToLower(host)]]
}

func usableIP(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("198.18.0.0/15").Contains(a)
}

// prepare looks the new destinations of a snapshot up, at once, before the
// statistics count it.
func (g *geoCache) prepare(snap coreapi.Connections) {
	c := g.a.core.Client()
	if c == nil {
		return
	}
	var want, names []string
	g.mu.Lock()
	if len(g.m) > 20000 || len(g.hosts) > 20000 {
		g.m, g.hosts = map[string]string{}, map[string]string{}
	}
	for i := range snap.Connections {
		conn := &snap.Connections[i]
		if ip := usage.DestinationAddr(conn); usableIP(ip) {
			if _, ok := g.m[ip]; !ok {
				g.m[ip] = "" // asked once, even if the answer does not come
				want = append(want, ip)
			}
			continue
		}
		host := strings.ToLower(conn.Metadata.Host)
		if host == "" {
			host = strings.ToLower(conn.Metadata.SniffHost)
		}
		if _, ok := g.hosts[host]; host != "" && !ok && len(names) < 16 {
			g.hosts[host] = ""
			names = append(names, host)
		}
	}
	g.mu.Unlock()
	if len(want) == 0 && len(names) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(g.a.ctx, 2*time.Second)
	defer cancel()
	if len(names) > 0 {
		var wg sync.WaitGroup
		for _, h := range names {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := c.DNSQuery(ctx, h, "A")
				if err != nil {
					return
				}
				for _, an := range r.Answer {
					if an.Type == 1 && usableIP(an.Data) {
						g.mu.Lock()
						g.hosts[h] = an.Data
						if _, ok := g.m[an.Data]; !ok {
							g.m[an.Data] = ""
							want = append(want, an.Data)
						}
						g.mu.Unlock()
						return
					}
				}
			}()
		}
		wg.Wait()
	}
	if len(want) == 0 {
		return
	}
	codes, err := c.GeoIP(ctx, want)
	if err != nil {
		return
	}
	g.mu.Lock()
	for ip, cc := range codes {
		g.m[ip] = cc
	}
	g.mu.Unlock()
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

var (
	readRemoteUsageFile = os.ReadFile
	parseRemoteCompact  = usage.ParseCompact
)

type remoteUsageEntry struct {
	size    int64
	modTime time.Time
	stats   remoteStats
}

// remoteUsageCache caches parsed remoteStats keyed by device ID alongside
// each file's size and modification time.
type remoteUsageCache struct {
	mu      sync.Mutex
	gen     uint64
	entries map[string]remoteUsageEntry
}

func (c *remoteUsageCache) generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

func (c *remoteUsageCache) get(id string, size int64, modTime time.Time) (remoteStats, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if !ok || e.size != size || !e.modTime.Equal(modTime) {
		return remoteStats{}, false
	}
	return e.stats, true
}

func (c *remoteUsageCache) put(gen uint64, id string, size int64, modTime time.Time, stats remoteStats) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return
	}
	if c.entries == nil {
		c.entries = map[string]remoteUsageEntry{}
	}
	c.entries[id] = remoteUsageEntry{size: size, modTime: modTime, stats: stats}
}

func (c *remoteUsageCache) deleteIfGen(gen uint64, id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return
	}
	delete(c.entries, id)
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

func (a *App) loadRemoteUsageEntry(gen uint64, id, path string, info os.FileInfo) (remoteStats, bool) {
	if cached, ok := a.usageRemote.get(id, info.Size(), info.ModTime()); ok {
		return cached, true
	}
	data, err := readRemoteUsageFile(path)
	if err != nil {
		a.usageRemote.deleteIfGen(gen, id)
		return remoteStats{}, false
	}
	var r remoteStats
	if json.Unmarshal(data, &r) != nil {
		a.usageRemote.deleteIfGen(gen, id)
		return remoteStats{}, false
	}
	days, err := parseRemoteCompact(r.Usage)
	if err != nil {
		a.usageRemote.deleteIfGen(gen, id)
		return remoteStats{}, false
	}
	r.id, r.days, r.Usage = id, days, nil
	a.usageRemote.put(gen, id, info.Size(), info.ModTime(), r)
	return r, true
}

// remoteUsage reads the statistics of the other devices.
func (a *App) remoteUsage() []remoteStats {
	dir := a.remoteUsageDir()
	gen := a.usageRemote.generation()
	entries, err := os.ReadDir(dir)
	if err != nil {
		a.usageRemote.prune(gen, nil)
		return nil
	}
	me := a.syncer.deviceID()
	present := make(map[string]bool, len(entries))
	var out []remoteStats
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if e.IsDir() || !ok || id == me {
			continue
		}
		info, err := e.Info()
		if err != nil || info.IsDir() {
			continue
		}
		present[id] = true
		if r, ok := a.loadRemoteUsageEntry(gen, id, filepath.Join(dir, e.Name()), info); ok {
			out = append(out, r)
		}
	}
	a.usageRemote.prune(gen, present)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// remoteUsageFor reads the statistics of only the requested device IDs.
func (a *App) remoteUsageFor(ids []string) []remoteStats {
	dir := a.remoteUsageDir()
	gen := a.usageRemote.generation()
	var out []remoteStats
	for _, id := range ids {
		if id == "" || strings.ContainsAny(id, `/\.:`) || !filepath.IsLocal(id+".json") {
			continue
		}
		path := filepath.Join(dir, id+".json")
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			a.usageRemote.deleteIfGen(gen, id)
			continue
		}
		if r, ok := a.loadRemoteUsageEntry(gen, id, path, info); ok {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ownUsage caches the outgoing envelope, not the live statistics.
type ownUsage struct {
	mu      sync.Mutex
	day     string
	data    []byte
	updated time.Time
}

func (a *App) ownUsageData() []byte {
	data, _ := a.ownUsageSnapshot()
	return data
}

func (a *App) ownUsageSnapshot() ([]byte, time.Time) {
	o := &a.usageOut
	o.mu.Lock()
	defer o.mu.Unlock()
	day := time.Now().Format(time.DateOnly)
	if o.data == nil || o.day != day {
		data, updated := a.usage.DailyCompact(60)
		r := remoteStats{Name: a.syncer.deviceName(), OS: currentOS(), Updated: updated, Usage: data}
		o.data, _ = json.Marshal(r)
		o.day, o.updated = day, updated
	}
	return o.data, o.updated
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
		data, err := os.ReadFile(filepath.Join(a.remoteUsageDir(), e.Name()))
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
	var r remoteStats
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	if len(r.Usage) == 0 || r.Usage[0] != '{' {
		return errors.New("invalid remote statistics")
	}
	_, err := usage.ParseCompact(r.Usage)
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
