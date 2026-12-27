package enhance

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestMeshConflictIsExplicit(t *testing.T) {
	ts := &Tailnet{Mode: "system"}
	et := EasyTier{Mode: "embedded", ProxyName: "ET", Routes: []string{"100.110.1.0/24"}, MagicDNS: true}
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
	excluded := cfg.Map("tun").Slice("route-exclude-address")
	tsAddress := false
	for _, s := range excluded {
		p := netip.MustParsePrefix(s.(string))
		if p.Contains(netip.MustParseAddr("100.110.1.9")) {
			t.Fatal("TUN bypasses preferred embedded route")
		}
		if p.Contains(netip.MustParseAddr("100.110.2.9")) {
			tsAddress = true
		}
	}
	if !tsAddress || !slices.Contains(cfg.Slice("rules"), any("IP-CIDR,100.110.1.0/24,ET,no-resolve")) {
		t.Fatal("missing peer or residual routes")
	}
	if got := cfg.Map("dns").Map("nameserver-policy").String("+.et.net"); got != "easytier://ET" {
		t.Fatal(got)
	}
	et.Priority = "tailscale"
	_, residual, err := MeshPrefixes(ts, et)
	if err != nil || len(residual) > 0 {
		t.Fatal(residual, err)
	}
}

func TestMeshRejectsDangerousOverrides(t *testing.T) {
	for _, route := range []string{"0.0.0.0/0", "127.0.0.1/32", "not a subnet"} {
		if _, _, err := MeshPrefixes(nil, EasyTier{Routes: []string{route}}); err == nil {
			t.Fatal(route)
		}
	}
	ts := &Tailnet{Mode: "embedded", ProxyName: "ts", Proxy: yamlx.MapOf("type", "tailscale")}
	for _, et := range []EasyTier{{Mode: "embedded", ProxyName: "ts"}, {Mode: "embedded", ProxyName: "et", Zone: "foo.ts.net", MagicDNS: true}} {
		if _, err := ApplyMesh(yamlx.NewMap(), ts, et); err == nil {
			t.Fatal(et)
		}
	}
}
