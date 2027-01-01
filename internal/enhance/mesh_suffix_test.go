package enhance

import (
	"slices"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestMeshPublicSuffixBoundary(t *testing.T) {
	for _, raw := range []string{"com", "Co.UK.", "github.io", "*.ts.net", "-bad.ts.net", "a..ts.net", ".team.example", "team.example..", "bad,REJECT", "127.0.0.1", "abc.123", "xn--.test", "a.localhost", strings.Repeat("x", 64) + ".net"} {
		if _, ok := MeshSuffix(raw); ok {
			t.Errorf("accepted %q", raw)
		}
		for _, mode := range []string{"system", "embedded"} {
			tn := &Tailnet{Mode: mode, ProxyName: "ts", Proxy: yamlx.NewMap(), Suffixes: []string{raw}, MagicDNS: true}
			cfg := yamlx.NewMap()
			if _, err := ApplyMesh(cfg, tn, EasyTier{}); err == nil || cfg.Len() != 0 {
				t.Errorf("coexistence accepted %q", raw)
			}
			cfg.EnsureMap("dns")
			if logs := ApplyTailscale(cfg, *tn); len(logs) == 0 || cfg.Map("dns").Map("nameserver-policy").Len() != 1 || len(cfg.Slice("rules")) != 3 {
				t.Errorf("%s did not isolate %q", mode, raw)
			}
		}
	}
	if got := suffixes(Tailnet{Suffixes: []string{"TAIL.ts.NET.", "Lab.Example.", "lab.example", "a.co.uk"}}); !slices.Equal(got, []string{"ts.net", "lab.example", "a.co.uk"}) {
		t.Fatalf("valid suffixes: %v", got)
	}
}

func TestMeshPreservesIndependentLocalResolvers(t *testing.T) {
	for _, stub := range []bool{true, false} {
		local := []any{"127.0.0.1:5353", "tcp://[::1]:53", "https://localhost/dns-query", "udp://127.0.0.53:1053", "dhcp://eth0"}
		policy := yamlx.MapOf("+.ts.net", "ts://node", "+.et.net", "rcode://name_error", "+.lan", []any{"system#DIRECT", "10.1.1.1"})
		d := yamlx.MapOf("nameserver", slices.Clone(local), "proxy-server-nameserver", []any{"10.1.1.1"}, "proxy-server-nameserver-policy", policy)
		cfg := yamlx.MapOf("dns", d)
		if stub {
			AvoidStubDNS(cfg, []string{"10.10.10.10"})
		} else {
			AvoidSystemDNS(cfg)
		}
		if !slices.Equal(d.Slice("nameserver"), local) || slices.Contains(policy.Slice("+.lan"), any("system#DIRECT")) || policy.String("+.ts.net") != "ts://node" || policy.String("+.et.net") != "rcode://name_error" {
			t.Errorf("stub=%t: unexpected DNS changes: %v", stub, d)
		}
	}
}
