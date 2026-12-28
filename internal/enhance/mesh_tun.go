package enhance

import (
	"net/netip"
	"runtime"

	tun "github.com/metacubex/sing-tun"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
	"go4.org/netipx"
)

// Windows and Darwin choose the longest prefix, not necessarily the mesh
// interface. A single static exclusion can turn a default route into a
// collection of routes more specific than the learned EasyTier subnet.
func protectMeshRoutes(cfg *yamlx.Map, learned, effective []string) error {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		// Linux uses policy routing; AutoRedirect explicitly excludes all
		// effective mesh routes in ApplyMesh.
		return nil
	}
	t := cfg.Map("tun")
	if auto, set := t.Bool("auto-route"); set && !auto {
		return nil
	}
	// Match mihomo's IPv4 TUN address and both current and legacy route
	// fields. EasyTier observations are IPv4; IPv6 exclusions cannot split
	// IPv4 routes. BuildAutoRouteRanges is pure and opens no device.
	addr := netip.MustParseAddr("198.18.0.1")
	if p, err := netip.ParsePrefix(cfg.Map("dns").String("fake-ip-range")); err == nil && p.Addr().Is4() {
		addr = p.Addr()
	}
	v4 := func(keys ...string) (out []netip.Prefix) {
		for _, key := range keys {
			for _, item := range t.Slice(key) {
				s, _ := item.(string)
				if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
					out = append(out, p)
				}
			}
		}
		return out
	}
	o := tun.Options{
		AutoRoute: true, Inet4Address: []netip.Prefix{netip.PrefixFrom(addr, 30)},
		Inet4RouteAddress:        v4("route-address", "inet4-route-address", "inet6-route-address"),
		Inet4RouteExcludeAddress: v4("route-exclude-address", "inet4-route-exclude-address", "inet6-route-exclude-address"),
	}
	ranges, err := o.BuildAutoRouteRanges(false)
	if err != nil {
		return err
	}
	// Compare with the original OS prefixes, not the aggregate used to
	// shorten DIRECT rules. Equal-length routes can also lose on metric.
	var conflicts netipx.IPSetBuilder
	found := false
	for _, raw := range learned {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		for _, route := range ranges {
			if route.Bits() >= p.Bits() && p.Overlaps(route) {
				conflicts.AddPrefix(p)
				found = true
				break
			}
		}
	}
	if !found {
		return nil
	}
	// Never bypass an intersection won by an embedded Tailscale node.
	allowed, err := meshSet(effective)
	if err != nil {
		return err
	}
	conflicts.Intersect(allowed)
	set, err := conflicts.IPSet()
	if err != nil {
		return err
	}
	for _, p := range set.Prefixes() {
		addUnique(t, "route-exclude-address", p.String())
	}
	return nil
}
