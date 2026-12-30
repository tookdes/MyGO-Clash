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
	want := map[string]bool{}
	for _, id := range ids {
		if id == me || id == "" {
			local = true
		}
		want[id] = true
	}
	var out []remoteStats
	for _, r := range a.remoteUsage() {
		if want[r.id] {
			out = append(out, r)
		}
	}
	return local, out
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

// remoteUsage reads the statistics of the other devices.
func (a *App) remoteUsage() []remoteStats {
	entries, _ := os.ReadDir(a.remoteUsageDir())
	me := a.syncer.deviceID()
	var out []remoteStats
	for _, e := range entries {
		id := strings.TrimSuffix(e.Name(), ".json")
		if e.IsDir() || id == me || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(a.remoteUsageDir(), e.Name()))
		if err != nil {
			continue
		}
		var r remoteStats
		if json.Unmarshal(data, &r) != nil {
			continue
		}
		days, err := usage.ParseCompact(r.Usage)
		if err != nil {
			continue
		}
		r.id, r.days = id, days
		out = append(out, r)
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
		return nil
	}
	if err := secure.WriteFileAtomic(path, data, 0o600); err != nil {
		log.Printf("keep the statistics of %s: %v", id, err)
		return err
	}
	return nil
}
