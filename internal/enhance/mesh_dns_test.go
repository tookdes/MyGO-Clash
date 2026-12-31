package enhance

import (
	"testing"

	mihomo "github.com/metacubex/mihomo/config"
	_ "github.com/metacubex/mihomo/hub/executor" // register the core's rule parser
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestMeshDNSDoesNotUsePublicFallback(t *testing.T) {
	for _, mode := range []string{"native", "stub", "stub-empty"} {
		cfg, err := yamlx.Parse([]byte(`dns:
  enable: true
  nameserver: [system]
  direct-nameserver: [192.0.2.5]
  proxy-server-nameserver: [system]
  nameserver-policy:
    '+.et.net': system
    'PRIVATE.ET.NET,public.invalid': 192.0.2.1
    '*.ts.net': 192.0.2.1
  proxy-server-nameserver-policy:
    '+.et.net': 192.0.2.1
`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyMesh(cfg, &Tailnet{Mode: "system", MagicDNS: true}, EasyTier{Mode: "external", MagicDNS: true}); err != nil {
			t.Fatal(err)
		}
		switch mode {
		case "native":
			AvoidSystemDNS(cfg)
		case "stub":
			AvoidStubDNS(cfg, []string{"192.0.2.2"})
		case "stub-empty":
			AvoidStubDNS(cfg, nil)
		}
		d := cfg.Map("dns")
		if d.Value("direct-nameserver-follow-policy") != true || d.Map("nameserver-policy").String("public.invalid") != "192.0.2.1" {
			t.Fatal(d.ToStd())
		}
		for _, key := range []string{"nameserver-policy", "proxy-server-nameserver-policy"} {
			if key == "proxy-server-nameserver-policy" && !d.Has("proxy-server-nameserver") {
				continue
			}
			p := d.Map(key)
			if p.String("+.et.net") != "rcode://name_error" || p.String("+.ts.net") != MagicDNSIP || p.Has("PRIVATE.ET.NET,public.invalid") || p.Has("*.ts.net") {
				t.Fatal(p.ToStd())
			}
		}
		b, err := yamlx.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mihomo.Parse(b); err != nil {
			t.Fatalf("%s: %v\n%s", mode, err, b)
		}
	}
}

// Parsing YAML alone does not check filter actions, and inspecting the
// resulting strings alone does not check whitelist inversion or rule order.
func TestMeshRealIPWithMihomo(t *testing.T) {
	for _, mode := range []string{"blacklist", "whitelist", "rule"} {
		t.Run(mode, func(t *testing.T) {
			filters := []any{"+.test.invalid", "+.et.net", "+.ts.net", "*.single.invalid", ".children.invalid", "exact.invalid", "+.a.*.invalid"}
			if mode == "rule" {
				filters = []any{"DOMAIN,peer.test.invalid,fake-ip", "DOMAIN,exact.invalid,real-ip", "MATCH,fake-ip"}
			}
			cfg := yamlx.MapOf("dns", yamlx.MapOf("enable", true, "enhanced-mode", "fake-ip", "nameserver", []any{"192.0.2.1"}, "fake-ip-filter-mode", mode, "fake-ip-filter", filters),
				"profile", yamlx.MapOf("store-selected", false, "store-fake-ip", false), "rules", []any{"MATCH,DIRECT"})
			parse := func() func(string) bool {
				t.Helper()
				b, err := yamlx.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := mihomo.Parse(b)
				if err != nil {
					t.Fatalf("%v\n%s", err, b)
				}
				return parsed.DNS.FakeIPSkipper.ShouldSkipped
			}
			before := parse()
			if _, err := ApplyMesh(cfg, &Tailnet{Mode: "system", MagicDNS: true}, EasyTier{Mode: "external", MagicDNS: true, PeerHosts: []string{"peer.test.invalid", "another.invalid"}}); err != nil {
				t.Fatal(err)
			}
			after := parse()
			for _, host := range []string{"peer.test.invalid", "another.invalid", "node.et.net", "et.net", "node.lab.ts.net", "ts.net"} {
				if !after(host) {
					t.Errorf("%s still gets a fake address", host)
				}
			}
			for _, host := range []string{"other.test.invalid", "other.invalid", "child.another.invalid", "exact.invalid", "x.single.invalid", "x.y.single.invalid", "children.invalid", "y.children.invalid", "z.y.children.invalid", "a.x.invalid", "x.a.y.invalid", "x.a.y.z.invalid"} {
				if before(host) != after(host) {
					t.Errorf("changed the original filter for %s", host)
				}
			}
		})
	}
}

func TestMeshWhitelistSetActions(t *testing.T) {
	d := yamlx.MapOf("fake-ip-filter-mode", "whitelist", "fake-ip-filter", []any{"rule-set:local,public", "geosite:cn"})
	meshRealIP(d, "peer.test.invalid")
	if !yamlx.Equal(d.Slice("fake-ip-filter"), []any{"DOMAIN,peer.test.invalid,real-ip", "RULE-SET,local,fake-ip", "RULE-SET,public,fake-ip", "GEOSITE,cn,fake-ip", "MATCH,real-ip"}) {
		t.Fatal(d.Slice("fake-ip-filter"))
	}
}
