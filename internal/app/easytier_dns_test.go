package app

import (
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
)

func dnsProfile(raw string) config.EasyTier {
	return config.EasyTier{Mode: "external", Active: "a", Profiles: []config.EasyTierProfile{{ID: "a", ConfigTOML: raw}}}
}

func TestMeshPeerBootstrapSkipsPrivateNames(t *testing.T) {
	e := dnsProfile(`[[peer]]
uri = 'tcp://secret.ET.NET.:1234'
[[peer]]
uri = 'tcp://secret.lab.ts.net:1234'
[[peer]]
uri = 'tcp://public.invalid:1234'`)
	e.MagicDNS = true
	var calls atomic.Int32
	m := &easyTierManager{}
	m.dns.lookup = func(_ context.Context, h string) []netip.Addr {
		if h != "public.invalid" {
			t.Errorf("private query: %s", h)
		}
		calls.Add(1)
		return nil
	}
	if got := m.routesWithDNS(e, t.Context()); got == nil || len(got.PeerHosts) != 3 || calls.Load() != 1 {
		t.Fatalf("routes=%v lookups=%d", got, calls.Load())
	}
}

func TestPeerDNSIndependentRecoveryAndExpiration(t *testing.T) {
	e := dnsProfile(`[[peer]]
uri = 'tcp://A.invalid.:1234'
[[peer]]
uri = 'udp://a.invalid:4321'
[[peers]]
uri = 'tcp://b.invalid:1234'
[[peer]]
uri = 'tcp://198.18.0.1:1234'
[[peer]]
uri = 'tcp://bad,real-ip:4321'
[[peer]]
uri = 'tcp://a..invalid:4321'
[[peer]]
uri = 'tcp://*.invalid:4321'
[[peer]]
uri = 'tcp://localhost.:4321'`)
	start := time.Now()
	now := start
	var a, b atomic.Int32
	m := &easyTierManager{a: &App{ctx: t.Context()}}
	m.dns.now = func() time.Time { return now }
	m.dns.lookup = func(_ context.Context, host string) []netip.Addr {
		switch host {
		case "a.invalid":
			if a.Add(1) == 1 {
				return []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1")}
			}
			return []netip.Addr{netip.MustParseAddr("198.19.10.2")}
		case "b.invalid":
			switch b.Add(1) {
			case 1:
				return nil
			case 2:
				return []netip.Addr{netip.MustParseAddr("192.0.2.2")}
			default:
				return []netip.Addr{netip.MustParseAddr("192.0.2.3")}
			}
		}
		t.Errorf("invalid host queried: %q", host)
		return nil
	}
	cold := m.cachedRoutes(e)
	if cold == nil || !slices.Equal(cold.PeerHosts, []string{"a.invalid", "b.invalid"}) || len(cold.Routes) != 0 || a.Load()+b.Load() != 0 {
		t.Fatalf("cold read: %+v", cold)
	}
	check := func(want ...string) {
		t.Helper()
		got := m.routesWithDNS(e, t.Context())
		if got == nil || !slices.Equal(got.Routes, want) || !slices.Equal(got.TunExclusions, want) {
			t.Fatalf("at %s: %+v, want %v", now.Sub(start), got, want)
		}
	}
	check("192.0.2.1/32")
	now = start.Add(peerLookupRetry)
	if got := m.cachedRoutes(e); len(got.Routes) != 1 || b.Load() != 1 {
		t.Fatal("read path triggered retry")
	}
	check("192.0.2.1/32", "192.0.2.2/32")
	if a.Load() != 1 || b.Load() != 2 {
		t.Fatal("retry refreshed healthy peer")
	}
	now = start.Add(peerLookupTTL + peerLookupRetry)
	check("192.0.2.1/32", "192.0.2.3/32")
	now = start.Add(peerMaxAge)
	check("192.0.2.3/32")
}

func TestPeerDNSConcurrentProfilesAndCancel(t *testing.T) {
	m := &easyTierManager{}
	a := dnsProfile("[[peer]]\nuri='tcp://a.invalid:1'")
	b := dnsProfile("[[peer]]\nuri='tcp://b.invalid:1'")
	started := make(chan struct{})
	var calls atomic.Int32
	m.dns.lookup = func(ctx context.Context, host string) []netip.Addr {
		if host == "a.invalid" && calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			return []netip.Addr{netip.MustParseAddr("192.0.2.99")}
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.2")}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.routesWithDNS(a, ctx)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("lookup did not start")
	}
	m.routesWithDNS(a, t.Context())
	m.routesWithDNS(b, t.Context())
	cancel()
	<-done
	if calls.Load() != 1 || len(m.cachedRoutes(a).Routes) != 0 || !slices.Equal(m.cachedRoutes(b).Routes, []string{"192.0.2.2/32"}) {
		t.Fatal("duplicate lookup or cross-profile pollution")
	}
	if got := m.routesWithDNS(a, t.Context()); !slices.Equal(got.Routes, []string{"192.0.2.2/32"}) || calls.Load() != 2 {
		t.Fatal("canceled lookup prevented immediate retry")
	}
}
