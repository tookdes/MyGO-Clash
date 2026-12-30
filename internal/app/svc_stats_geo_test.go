package app

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/usage"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestGeoOfflineAccounting(t *testing.T) {
	dns := yamlx.MapOf("fake-ip-range", "28.0.0.1/8", "fake-ip-range6", "fc00::/18")
	a := &App{core: &coremgr.Manager{}, runtime: &profiles.Runtime{Core: yamlx.MapOf("dns", dns)}, usage: usage.Open(filepath.Join(t.TempDir(), "usage.json"))}
	a.geo = newGeoCache(a)
	a.applyStatsOptions(config.Settings{Stats: config.Stats{ExcludeLocal: true}})
	a.usage.Observe(coreapi.Connections{})
	var snap coreapi.Connections
	for i, ip := range []string{"28.1.2.3", "::ffff:28.1.2.3", "fc00::1", "198.18.0.2", "", "8.8.8.8", "28.0.0.9", "1.1.1.1"} {
		c := coreapi.Connection{ID: string(rune('a' + i)), Chains: []string{"proxy"}, Download: 10}
		c.Metadata = coreapi.ConnectionMetadata{DestinationIP: ip, Host: "private.example", RemoteDestination: "1.1.1.1:443"}
		if i == 5 {
			c.Metadata.DestinationGeoIP = []string{"invalid", "jp"}
		}
		if i == 6 {
			c.Chains[0] = "DIRECT"
		}
		snap.Connections = append(snap.Connections, c)
		snap.DownloadTotal += c.Download
	}
	g := a.geo
	g.prepare(snap) // no live core, just the applied configuration
	calls := 0
	query := func(ctx context.Context, ips []string) (map[string]string, error) {
		calls++
		if !slices.Equal(ips, []string{"1.1.1.1"}) {
			t.Fatal(ips)
		}
		if calls == 1 {
			return nil, errors.New("core unavailable")
		}
		return map[string]string{"1.1.1.1": "AU"}, nil
	}
	for range 3 {
		g.populate(t.Context(), snap, query)
	}
	if calls != 2 {
		t.Fatal(calls)
	}
	a.usage.Observe(snap)
	r := a.usage.Query(usage.StatsQuery{Range: "today"})
	if r.Down != 80 || r.Conns != 8 {
		t.Fatal(r.Down, r.Conns)
	}
	got := map[string]int64{}
	for _, item := range r.Countries {
		got[item.Name] = item.Down
	}
	if got["JP"] != 10 || got["AU"] != 20 || got[usage.Unknown] != 50 {
		t.Fatal(got)
	}
	// Cached real addresses must no longer be used when a new profile
	// assigns them to the fake pool.
	dns.Set("fake-ip-range", "1.1.1.0/24")
	g.prepare(snap)
	if _, ip := usage.CountryTarget(&snap.Connections[7], g.isFake); ip.IsValid() {
		t.Fatal(ip)
	}
	if _, ip := usage.CountryTarget(&snap.Connections[0], g.isFake); !ip.IsValid() {
		t.Fatal("old range retained")
	}
	dns.Set("enhanced-mode", "redir-host")
	g.prepare(snap)
	if g.isFake(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("inactive fake pool still classified as synthetic")
	}
}

func TestGeoBoundedCache(t *testing.T) {
	g := newGeoCache(nil)
	first := netip.MustParseAddr("1.2.3.4")
	ip := first
	for range geoCapacity + 1 {
		g.remember(ip, "AU")
		ip = ip.Next()
	}
	if len(g.m) != geoCapacity || g.m[first] != "" || g.m[first.Next()] != "AU" {
		t.Fatal("expected single oldest eviction")
	}
}

func BenchmarkGeoFakeIP(b *testing.B) {
	g := newGeoCache(nil)
	g.v4 = netip.MustParsePrefix("28.0.0.1/8")
	snap := coreapi.Connections{Connections: make([]coreapi.Connection, 1000)}
	for i := range snap.Connections {
		snap.Connections[i].Metadata = coreapi.ConnectionMetadata{Host: "private.example", DestinationIP: "28.1.2.3"}
	}
	b.ReportAllocs()
	for b.Loop() {
		g.populate(b.Context(), snap, nil)
	}
}
