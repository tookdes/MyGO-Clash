package enhance

import (
	"testing"

	mihomo "github.com/metacubex/mihomo/config"
	_ "github.com/metacubex/mihomo/hub/executor" // register the core's rule parser
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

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
