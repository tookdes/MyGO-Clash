package corehost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	geo "github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/mmdb"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inner"
	"github.com/metacubex/mihomo/log"
	"github.com/oschwald/maxminddb-golang"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/corehost/geodata"
	"github.com/mygo-clash/mygo-clash/internal/geocheck"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

var geoMirrors = []string{
	"https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/",
	"https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/",
	"https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/",
	"https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/",
}

type geoFile struct {
	key, name string
	path      func() string
}

var databases = []geoFile{
	{"asn", "GeoLite2-ASN.mmdb", C.Path.ASN},
	{"mmdb", "geoip.metadb", C.Path.MMDB},
	{"geoip", "geoip.dat", C.Path.GeoIP},
	{"geosite", "geosite.dat", C.Path.GeoSite},
}

// A rule type, optionally inside a logical rule, or a DNS policy prefix.
// Never inspect comments, proxy names or geox-url: MyGO fills in all four URLs.
var geoToken = regexp.MustCompile(`(?i)(?:^|\()\s*(?:SRC-)?(IP-ASN|GEOIP|GEOSITE)\s*[:,]`)

type geoPlan struct {
	need     map[string]bool // true: required; false: offline preseed only
	sources  map[string]string
	interval time.Duration
}

func planGeo(cfg *yamlx.Map) geoPlan {
	p := geoPlan{need: map[string]bool{}, sources: map[string]string{}}
	if auto, _ := cfg.Bool("geo-auto-update"); auto {
		h, _ := cfg.Int("geo-update-interval")
		if h <= 0 || h > 168 {
			h = 24
		}
		p.interval = time.Duration(h) * time.Hour
	}
	ip := "mmdb"
	if dat, _ := cfg.Bool("geodata-mode"); dat {
		ip = "geoip"
	}
	for _, f := range databases {
		p.sources[f.key] = strings.TrimSpace(cfg.Map("geox-url").String(f.key))
	}
	mark := func(s string) {
		for _, match := range geoToken.FindAllStringSubmatch(s, -1) {
			switch strings.ToUpper(match[1]) {
			case "IP-ASN":
				p.need["asn"] = true
			case "GEOIP":
				p.need[ip] = true
			case "GEOSITE":
				p.need["geosite"] = true
			}
		}
	}
	var scan func(any)
	scan = func(x any) {
		switch v := x.(type) {
		case string:
			mark(v)
		case []any:
			for _, item := range v {
				scan(item)
			}
		case *yamlx.Map:
			v.Range(func(k string, val any) bool { mark(k); scan(val); return true })
		}
	}
	for _, k := range []string{"rules", "sub-rules", "dns", "sniffer", "hosts"} {
		scan(cfg.Value(k))
	}
	dns := cfg.Map("dns")
	if enabled, _ := dns.Bool("enable"); enabled {
		ff := dns.Map("fallback-filter")
		if b, ok := ff.Bool("geoip"); b || (!ok && len(dns.Slice("fallback")) != 0) {
			p.need[ip] = true
		}
		if len(ff.Slice("geosite")) != 0 {
			p.need["geosite"] = true
		}
	}
	providers := cfg.Map("rule-providers")
	for _, name := range providers.Keys() {
		pr := providers.Map(name)
		if !strings.EqualFold(pr.String("behavior"), "classical") {
			continue
		}
		scan(pr.Value("payload"))
		// The contents of a remote classical provider may not be known until
		// after initialization. Never block on the network solely for that.
		if pr.String("type") != "inline" {
			for _, k := range []string{ip, "geosite", "asn"} {
				if _, found := p.need[k]; !found {
					p.need[k] = false
				}
			}
		}
	}
	return p
}

// geoStore is serialized with parsing and apply. Only cache expensive DAT
// validation; MMDBs must actually open under the current process identity.
type geoStore struct {
	checked map[string]os.FileInfo
	plan    geoPlan
	next    time.Time
}

func (g *geoStore) check(path, key string) error {
	if key == "asn" || key == "mmdb" {
		return geocheck.Check(path, key)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if old := g.checked[path]; old != nil && os.SameFile(old, fi) && old.Size() == fi.Size() && fi.ModTime() == old.ModTime() {
		return nil
	}
	if err := geocheck.Check(path, key); err != nil {
		return err
	}
	if g.checked == nil {
		g.checked = make(map[string]os.FileInfo)
	}
	g.checked[path] = fi
	return nil
}

func databasePath(f geoFile) (string, error) {
	path := f.path()
	if path == "" {
		if _, err := os.ReadDir(C.Path.HomeDir()); err != nil {
			return "", err
		}
		return "", fmt.Errorf("empty %s path under %s", f.key, C.Path.HomeDir())
	}
	return filepath.Abs(path)
}

func (g *geoStore) prepare(ctx context.Context, mode, raw string) (geoPlan, error) {
	if ctx.Err() != nil {
		return geoPlan{}, ctx.Err()
	}
	cfg, err := yamlx.Parse([]byte(raw))
	if err != nil {
		return geoPlan{}, err
	}
	p := planGeo(cfg)
	// Presence of an ASN rule cannot always be deduced locally (providers,
	// scripts). Preseed a missing built-in copy without a network request.
	// Only an opaque (non-inline classical) provider might invoke InitASN
	// despite no visible ASN rule. Domain and IP-only lists cannot do so.
	_, providerMayNeedASN := p.need["asn"]
	if !providerMayNeedASN {
		if path := C.Path.ASN(); path != "" {
			if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
				p.need["asn"] = false
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	for _, f := range databases {
		required, used := p.need[f.key]
		if !used {
			continue
		}
		if err := ctx.Err(); err != nil {
			return p, err
		}
		path, err := databasePath(f)
		if err == nil {
			err = g.ensure(ctx, f, path, p.sources[f.key], required)
		}
		if err != nil {
			// Never pass a known bad file to InitASN/InitGeoIP: mihomo
			// otherwise unlinks it even for access and mmap errors.
			if !required && f.key == "asn" && !providerMayNeedASN {
				log.Warnln("[Geo] optional %s %s: %v", f.key, path, err)
				continue
			}
			return p, fmt.Errorf("geo [%s] %s %s: %w", mode, f.key, path, err)
		}
	}
	return p, ctx.Err()
}

func (g *geoStore) ensure(ctx context.Context, f geoFile, path, preferred string, required bool) error {
	err := g.check(path, f.key)
	if err == nil {
		return nil
	}
	missing := errors.Is(err, os.ErrNotExist)
	if !missing && !errors.Is(err, geocheck.Invalid) {
		return err
	}
	if !missing {
		log.Warnln("[Geo] %s: %v; keeping file until a verified replacement is ready", path, err)
	}
	if f.key == "asn" {
		alias := filepath.Join(filepath.Dir(path), f.name)
		if r, openErr := os.Open(alias); openErr == nil {
			placeErr := place(ctx, path, r, f.key)
			_ = r.Close()
			if placeErr == nil {
				log.Infoln("[Geo] %s from %s", path, alias)
				return nil
			}
			log.Warnln("[Geo] %s: %v", alias, placeErr)
		}
	}
	if b, ok := geodata.Read(f.name); ok {
		if e := place(ctx, path, bytes.NewReader(b), f.key); e == nil {
			log.Infoln("[Geo] %s from the app", path)
			return nil
		} else if !errors.Is(e, geocheck.Invalid) {
			return e
		}
	}
	if !required {
		if missing {
			return nil
		}
		return err
	}
	if e := fetchGeo(ctx, f, path, preferred, false); e != nil {
		return errors.Join(err, e)
	}
	return nil
}

// A local, custom database is not interchangeable with a public mirror.
func geoSources(f geoFile, preferred string) ([]string, bool) {
	var sources []string
	if preferred != "" {
		sources = append(sources, preferred)
		if !slices.ContainsFunc(geoMirrors, func(base string) bool { return preferred == base+f.name }) {
			return sources, true
		}
	}
	for _, mirror := range geoMirrors {
		if u := mirror + f.name; !slices.Contains(sources, u) {
			sources = append(sources, u)
		}
	}
	return sources, false
}

func fetchGeo(ctx context.Context, f geoFile, path, preferred string, running bool) error {
	sources, custom := geoSources(f, preferred)
	var errs []error
	for _, raw := range sources {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			errs = append(errs, errors.New("invalid geo source URL"))
			continue
		}
		one, cancel := context.WithTimeout(ctx, 14*time.Second)
		// Only committed updates can rely on the tunnel. Use its in-memory
		// inbound, never an unauthenticated loopback port. Limit fallback
		// to public assets and share one deadline between the two routes.
		if running && inner.GetTunnel() != nil {
			via, stop := context.WithTimeout(one, 8*time.Second)
			err = download(via, raw, path, f.key, true)
			stop()
			if err != nil && !custom && one.Err() == nil {
				err = download(one, raw, path, f.key, false)
			}
		} else {
			err = download(one, raw, path, f.key, false)
		}
		cancel()
		if err == nil {
			log.Infoln("[Geo] %s from %s", path, u.Hostname())
			return nil
		}
		// A custom URL may include a token in its userinfo, path or query.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		errs = append(errs, fmt.Errorf("%s: %w", u.Hostname(), err))
	}
	return errors.Join(errs...)
}

func download(ctx context.Context, raw, path, key string, viaCore bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment, DialContext: (&net.Dialer{Timeout: 6 * time.Second}).DialContext,
		TLSHandshakeTimeout: 6 * time.Second, ResponseHeaderTimeout: 8 * time.Second, DisableKeepAlives: true,
	}
	if viaCore {
		tunnel := inner.GetTunnel()
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return inner.HandleTcp(tunnel, addr, "")
		}
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 8 || req.URL.Scheme != "https" || req.URL.User != nil {
			return errors.New("unsafe Geo redirect")
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return place(ctx, path, resp.Body, key)
}

func place(ctx context.Context, path string, r io.Reader, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".geo-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(r, geocheck.MaxBytes+1))
	if err == nil && n > geocheck.MaxBytes {
		err = fmt.Errorf("%w: too large", geocheck.Invalid)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := geocheck.Check(tmp.Name(), key); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	switch key {
	case "asn":
		mmdb.ReloadASN()
	case "mmdb":
		mmdb.ReloadIP()
		geoIPCache.invalidate()
	case "geoip":
		geo.ClearGeoIPCache()
	case "geosite":
		geo.ClearGeoSiteCache()
	}
	return nil
}

func (g *geoStore) commit(plan geoPlan) {
	if g.plan.interval != plan.interval || g.next.IsZero() {
		g.next = time.Now().Add(plan.interval)
	}
	g.plan = plan
}

// The embedded executor sets updater preferences but only mihomo's main
// registers its ticker. Use one host-owned job and the same verified writer
// for manual and automatic updates. Never unlink a mapped file to make room.
func (g *geoStore) update(ctx context.Context) error {
	var errs []error
	for _, f := range databases {
		if err := ctx.Err(); err != nil {
			return err
		}
		active := g.plan.need[f.key]
		switch f.key {
		case "asn":
			active = active || geo.ASNEnable()
		case "geoip":
			active = active || geo.GeoIpEnable() && geo.GeodataMode()
		case "mmdb":
			active = active || geo.GeoIpEnable() && !geo.GeodataMode()
		case "geosite":
			active = active || geo.GeoSiteEnable()
		}
		if !active {
			continue
		}
		path, err := databasePath(f)
		if err == nil {
			err = fetchGeo(ctx, f, path, g.plan.sources[f.key], true)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", f.key, path, err))
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	g.next = time.Now().Add(g.plan.interval)
	return errors.Join(errs...)
}

func (h *host) autoGeo(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if !h.applyMu.TryLock() {
				continue
			}
			if ctx.Err() == nil && h.geo.plan.interval > 0 && !now.Before(h.geo.next) {
				job, cancel := context.WithTimeout(ctx, 110*time.Second)
				if err := h.geo.update(job); err != nil && ctx.Err() == nil {
					// A job timeout must not turn the minute ticker into a retry loop.
					h.geo.next = time.Now().Add(h.geo.plan.interval)
					log.Warnln("[Geo] automatic update: %v", err)
				}
				cancel()
			}
			h.applyMu.Unlock()
		}
	}
}

func (g *geoStore) files(mode string) []coreapi.GeoFile {
	out := []coreapi.GeoFile{}
	for _, f := range databases {
		path, err := databasePath(f)
		info := coreapi.GeoFile{Name: filepath.Base(path), Path: path, Mode: mode}
		if err == nil {
			var st os.FileInfo
			st, err = os.Lstat(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err == nil {
				info.Size, info.Updated = st.Size(), st.ModTime().Unix()
				err = g.check(path, f.key)
			}
		}
		if err != nil {
			info.Error = err.Error()
		}
		out = append(out, info)
	}
	return out
}

type mmdbCache struct {
	mu      sync.RWMutex
	homeDir string
	path    string
	info    os.FileInfo
	reader  *maxminddb.Reader
}

var geoIPCache mmdbCache

// resolveMMDBPath mirrors C.Path.MMDB() without writing mihomo's unsynchronized
// package-level C.GeoipName variable, keeping concurrent lookups race-free.
func resolveMMDBPath(home string) string {
	if home == "" {
		return ""
	}
	files, err := os.ReadDir(home)
	if err != nil {
		return ""
	}
	for _, fi := range files {
		if fi.IsDir() {
			continue
		}
		if strings.EqualFold(fi.Name(), "Country.mmdb") ||
			strings.EqualFold(fi.Name(), "geoip.db") ||
			strings.EqualFold(fi.Name(), "geoip.metadb") {
			return filepath.Join(home, fi.Name())
		}
	}
	return filepath.Join(home, "geoip.metadb")
}

func sameMMDBFile(path string, old os.FileInfo, wantPath string, cur os.FileInfo) bool {
	return path == wantPath && old != nil && cur != nil &&
		os.SameFile(old, cur) && old.Size() == cur.Size() && old.ModTime().Equal(cur.ModTime())
}

func (c *mmdbCache) get(home string) *maxminddb.Reader {
	if home == "" {
		return nil
	}

	c.mu.RLock()
	cachedHome, cachedPath, cachedInfo, cachedReader := c.homeDir, c.path, c.info, c.reader
	c.mu.RUnlock()
	if cachedReader != nil && cachedHome == home && cachedPath != "" {
		if fi, err := os.Stat(cachedPath); err == nil && sameMMDBFile(cachedPath, cachedInfo, cachedPath, fi) {
			return cachedReader
		}
	}

	path := resolveMMDBPath(home)
	if path == "" {
		c.clearIfLoaded()
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > geocheck.MaxBytes {
		c.clearIfLoaded()
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Re-resolve and re-stat under the write lock so a concurrent place()
	// cannot leave us caching metadata from before os.Rename.
	path = resolveMMDBPath(home)
	if path == "" {
		c.resetLocked()
		return nil
	}
	fi, err = os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > geocheck.MaxBytes {
		c.resetLocked()
		return nil
	}
	if c.reader != nil && c.homeDir == home && sameMMDBFile(c.path, c.info, path, fi) {
		return c.reader
	}

	data, err := os.ReadFile(path)
	if err != nil || int64(len(data)) > geocheck.MaxBytes {
		c.resetLocked()
		return nil
	}
	r, err := maxminddb.FromBytes(data)
	if err != nil {
		c.resetLocked()
		return nil
	}
	c.homeDir = home
	c.path = path
	c.info = fi
	c.reader = r
	return r
}

func (c *mmdbCache) clearIfLoaded() {
	c.mu.RLock()
	loaded := c.reader != nil
	c.mu.RUnlock()
	if loaded {
		c.invalidate()
	}
}

func (c *mmdbCache) invalidate() {
	c.mu.Lock()
	c.resetLocked()
	c.mu.Unlock()
}

func (c *mmdbCache) resetLocked() {
	// FromBytes readers hold no open file descriptor or mmap; drop the
	// reference so concurrent Lookup calls finish safely and GC reclaims it.
	c.homeDir = ""
	c.path = ""
	c.info = nil
	c.reader = nil
}

// Reuse an in-memory MMDB reader independent of the rule engine.
// A missing/unreadable optional GeoIP database must not trigger log.Fatal,
// and holding bytes in memory avoids file locks during Windows updates.
func lookupCountries(ips []string) map[string]string {
	out := make(map[string]string, min(len(ips), 512))
	if len(ips) == 0 {
		return out
	}
	r := geoIPCache.get(C.Path.HomeDir())
	if r == nil {
		return out
	}
	for _, s := range ips[:min(len(ips), 512)] {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		var v any
		if r.Lookup(ip, &v) != nil {
			continue
		}
		var codes []any
		switch rec := v.(type) {
		case string:
			codes = []any{rec}
		case []any:
			codes = rec
		case map[string]any:
			country, _ := rec["country"].(map[string]any)
			codes = []any{country["iso_code"]}
		}
		for _, code := range codes {
			if c, ok := code.(string); ok && len(c) == 2 {
				out[s] = strings.ToUpper(c)
				break
			}
		}
	}
	return out
}
