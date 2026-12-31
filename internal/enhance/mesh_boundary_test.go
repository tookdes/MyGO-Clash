package enhance

import (
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestMeshDomainBoundary(t *testing.T) {
	for _, bad := range []string{"node,REJECT", "a\nb", "+.test", "*.test", "a..b", "name:port", "a/b", "-host.test"} {
		for _, et := range []EasyTier{{PeerHosts: []string{"a.test", bad}}, {MagicDNS: true, Zone: bad}} {
			cfg := yamlx.NewMap()
			if _, err := ApplyMesh(cfg, &Tailnet{Mode: "system"}, et); err == nil || cfg.Len() != 0 {
				t.Fatalf("invalid host %q mutated config or accepted", bad)
			}
		}
		if _, err := ApplyMesh(yamlx.NewMap(), &Tailnet{Mode: "system", Suffixes: []string{bad}}, EasyTier{}); err == nil {
			t.Fatalf("invalid suffix %q accepted", bad)
		}
	}
}
