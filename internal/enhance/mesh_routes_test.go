package enhance

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestSystemMeshColdDNSIsAuthoritative(t *testing.T) {
	et := EasyTier{Mode: "system", MagicDNS: true}
	for _, cold := range []bool{true, false} {
		if !cold {
			et.Routes = []string{"10.5.0.0/24", "192.0.2.1/32"}
			et.MagicHosts = map[string]netip.Addr{
				"nas.et.net":    netip.MustParseAddr("10.5.0.3"),
				"public.et.net": netip.MustParseAddr("192.0.2.1"),
				"other.et.net":  netip.MustParseAddr("10.6.0.1"),
			}
		}
		hosts, err := MeshDNSHosts(nil, et)
		if err != nil || cold && len(hosts) != 0 || !cold && (len(hosts) != 1 || hosts["nas.et.net"] != et.MagicHosts["nas.et.net"]) {
			t.Fatal(hosts, err)
		}
		d := yamlx.MapOf("nameserver-policy", yamlx.MapOf("example.org, NAS.ET.NET. ", "system"))
		if _, err := ApplyMesh(yamlx.MapOf("dns", d), nil, et); err != nil {
			t.Fatal(err)
		}
		p := d.Map("nameserver-policy")
		if p.String("+.et.net") != "et://"+MeshDNSName || p.String("example.org") != "system" || p.Has("example.org, NAS.ET.NET. ") {
			t.Fatal(p.ToStd())
		}
	}
}

func TestMeshConflictIsExplicit(t *testing.T) {
	ts := &Tailnet{Mode: "system"}
	et := EasyTier{Mode: "external", Routes: []string{"100.110.1.0/24"}, MagicDNS: true}
	cfg := yamlx.MapOf("dns", yamlx.NewMap(), "tun", yamlx.MapOf("enable", true))
	if _, err := ApplyMesh(cfg, ts, et); !errors.Is(err, ErrMeshConflict) {
		t.Fatalf("conflict accepted: %v", err)
	}
	if cfg.Has("rules") || cfg.Has("proxies") {
		t.Fatal("mutated candidate on unresolved route conflict")
	}
	et.Priority = "easytier"
	if _, err := ApplyMesh(cfg, ts, et); err != nil {
		t.Fatal(err)
	}
	// EasyTier runs its own OS TUN, so both the EasyTier subnet and the
	// remaining Tailscale subnets are excluded from the core's TUN.
	excluded := cfg.Map("tun").Slice("route-exclude-address")
	etAddr, tsAddr := false, false
	for _, s := range excluded {
		p := netip.MustParsePrefix(s.(string))
		if p.Contains(netip.MustParseAddr("100.110.1.9")) {
			etAddr = true
		}
		if p.Contains(netip.MustParseAddr("100.110.2.9")) {
			tsAddr = true
		}
	}
	if !etAddr || !tsAddr {
		t.Fatalf("missing exclusions: %v", excluded)
	}
	if !slices.Contains(cfg.Slice("rules"), any("IP-CIDR,100.110.1.0/24,DIRECT,no-resolve")) {
		t.Fatal("missing EasyTier direct rule")
	}
	if got := cfg.Map("dns").Map("nameserver-policy").String("+.et.net"); got != "et://"+MeshDNSName {
		t.Fatal(got)
	}
	et.Priority = "tailscale"
	_, residual, err := MeshPrefixes(ts, et)
	if err != nil || len(residual) > 0 {
		t.Fatal(residual, err)
	}
}

func TestMeshAutoRedirectExcludesLearnedSubnets(t *testing.T) {
	cfg := yamlx.MapOf("tun", yamlx.MapOf("enable", true, "auto-route", true, "auto-redirect", true))
	et := EasyTier{Mode: "external", Routes: []string{"10.40.0.0/16", "192.0.2.4/32"}, TunExclusions: []string{"192.0.2.4/32"}}
	if _, err := ApplyMesh(cfg, nil, et); err != nil {
		t.Fatal(err)
	}
	got := cfg.Map("tun").Slice("route-exclude-address")
	for _, p := range et.Routes {
		if !slices.Contains(got, any(p)) {
			t.Fatalf("auto-redirect would intercept %s: %v", p, got)
		}
	}
}

func TestMeshRejectsDangerousOverrides(t *testing.T) {
	for _, route := range []string{"0.0.0.0/0", "127.0.0.1/32", "not a subnet"} {
		if _, _, err := MeshPrefixes(nil, EasyTier{Routes: []string{route}}); err == nil {
			t.Fatal(route)
		}
	}
	ts := &Tailnet{Mode: "embedded", ProxyName: "ts", Proxy: yamlx.MapOf("type", "tailscale")}
	for _, et := range []EasyTier{{Mode: "external", Zone: "foo.ts.net", MagicDNS: true}} {
		if _, err := ApplyMesh(yamlx.NewMap(), ts, et); err == nil {
			t.Fatal(et)
		}
	}
}
