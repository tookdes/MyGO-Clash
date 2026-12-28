//go:build darwin

package app

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	mihomo "github.com/metacubex/mihomo/config"
	LC "github.com/metacubex/mihomo/listener/config"
	tun "github.com/metacubex/sing-tun"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// Replay the four /24s from the macOS incident, with synthetic endpoints.
// Parse the emitted YAML and calculate the Darwin route list, without
// opening a TUN, touching the routing table or starting a real core.
func TestDarwinEasyTierKeepsLiveTun(t *testing.T) {
	a, _ := startupApp(t, nil)
	st := config.Defaults()
	st.Tun.Enabled, st.Tun.AutoRoute = true, true
	st.Tun.RouteExcludeAddress = []string{"203.0.113.0/24"}
	st.EasyTier = config.EasyTier{Mode: "external", Active: "lab", MagicDNS: true, Profiles: []config.EasyTierProfile{{ID: "lab", ConfigTOML: `ipv4 = '10.31.0.2/24'
[[peer]]
uri = 'tcp://198.51.100.15:11010'`}}}
	sample := coreapi.EasyTierStatus{Source: "external", BackendState: "Running", IPv4: "10.31.0.2", NativePrefix: "10.31.0.0/24", Routes: []string{"10.0.0.0/24", "192.168.0.0/24", "192.168.1.0/24", "192.168.43.0/24"}}
	a.et.profile = st.EasyTier.Active
	build := func(obs coreapi.EasyTierStatus) (mihomo.RawTun, []netip.Prefix, []any) {
		t.Helper()
		a.et.snapshot = obs
		in := a.inputs(st)
		in.Base.Tun.Enable = true
		in.Base.Tun.DNSMode = "native"
		in.EasyTier = a.et.cachedRoutes(st.EasyTier)
		rt, err := a.profiles.Generate(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		data, err := yamlx.Marshal(rt.Core)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := mihomo.UnmarshalRawConfig(data)
		if err != nil {
			t.Fatal(err)
		}
		opt := tun.Options{AutoRoute: raw.Tun.AutoRoute, Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}, Inet4RouteExcludeAddress: raw.Tun.RouteExcludeAddress}
		ranges, err := opt.BuildAutoRouteRanges(false)
		if err != nil {
			t.Fatal(err)
		}
		return raw.Tun, ranges, rt.Core.Slice("rules")
	}
	initial, ranges, _ := build(coreapi.EasyTierStatus{})
	if len(ranges) == 0 || ranges[0].String() != "1.0.0.0/8" || !slices.Contains(initial.RouteExcludeAddress, netip.MustParsePrefix("198.51.100.15/32")) || !slices.Contains(initial.RouteExcludeAddress, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("bad initial routes: %v", initial.RouteExcludeAddress)
	}
	for i := 0; i < 4; i++ {
		got, next, rules := build(sample)
		before := LC.Tun{Enable: true, RouteExcludeAddress: initial.RouteExcludeAddress}
		after := LC.Tun{Enable: true, RouteExcludeAddress: got.RouteExcludeAddress}
		if !before.Equal(after) || !reflect.DeepEqual(initial, got) || !slices.Equal(ranges, next) {
			t.Fatalf("poll %d would recreate TUN: %v -> %v; first route %s -> %s", i, initial.RouteExcludeAddress, got.RouteExcludeAddress, ranges[0], next[0])
		}
		// Adjacent /24s can be represented by one /23. Compare coverage,
		// not the exact spelling of the individual DIRECT rules.
		for _, raw := range sample.Routes {
			want := netip.MustParsePrefix(raw)
			if !slices.ContainsFunc(rules, func(v any) bool {
				rule, _ := v.(string)
				cidr, ok := strings.CutPrefix(rule, "IP-CIDR,")
				if !ok {
					return false
				}
				cidr, ok = strings.CutSuffix(cidr, ",DIRECT,no-resolve")
				p, err := netip.ParsePrefix(cidr)
				return ok && err == nil && p.Bits() <= want.Bits() && p.Contains(want.Addr())
			}) {
				t.Fatalf("missing DIRECT for %s", raw)
			}
		}
		switch i {
		case 0:
			sample.Peers = []coreapi.EasyTierPeer{{IPv4: "10.32.0.4"}}
		case 1:
			sample.Routes = sample.Routes[:2]
		case 2:
			sample = coreapi.EasyTierStatus{Source: "external", BackendState: "Starting"}
		}
	}
}
