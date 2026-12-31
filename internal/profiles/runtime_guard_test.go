package profiles

import (
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestGenerateGuardsAfterExtensions(t *testing.T) {
	m := newManager(t)
	const raw = sub + `proxy-providers:
  nodes: {type: inline, payload: [{name: live, type: socks5, server: 192.0.2.1, port: 1080}]}
iptables: {enable: true, dns-redirect: false, inbound-interface: eth0}
`
	p, err := m.Create(t.Context(), NewProfile{Type: TypeLocal, Name: "guard", Content: raw})
	if err != nil {
		t.Fatal(err)
	}
	for kind, body := range map[string]string{
		TypeGroups: `append: [{name: sequence, type: select, use: [nodes]}]`,
		TypeMerge:  `append-proxy-groups: [{name: chosen, type: select, use: [nodes], empty-fallback: HK}]`,
		TypeScript: `function main(c) {
			c.iptables.enable = true;
			c["proxy-groups"].push({name: "late", type: "select", "include-all-providers": true});
			return c;
		}`,
	} {
		uid, err := m.Extension(p.UID, kind)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.SetContent(uid, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tun := range []bool{true, false} {
		rt, err := m.Generate(t.Context(), Inputs{Base: enhance.Base{
			Mode: "rule", LogLevel: "info", TProxyPort: 7893, Tun: enhance.Tun{Enable: tun, Stack: "mixed"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		for _, cfg := range []*yamlx.Map{rt.Display, rt.Core} {
			ipt := cfg.Map("iptables")
			if cfg.Map("tun").Value("enable") != tun || ipt.Value("enable") != false || ipt.String("inbound-interface") != "eth0" {
				t.Fatalf("tun=%t: iptables=%v", tun, ipt)
			}
			groups := cfg.Slice("proxy-groups")
			if len(groups) != 4 {
				t.Fatalf("groups=%v logs=%v", groups, rt.Logs)
			}
			for i, want := range []string{"", "REJECT", "HK", "REJECT"} {
				g := groups[i].(*yamlx.Map)
				if got := g.String("empty-fallback"); got != want {
					t.Errorf("%s fallback=%q, want %q", g.String("name"), got, want)
				}
			}
			seq := groups[1].(*yamlx.Map)
			if seq.String("type") != "select" || seq.Has("proxies") || !yamlx.Equal(seq.Slice("use"), []any{"nodes"}) {
				t.Fatalf("changed sequence selector: %v", seq)
			}
		}
	}
}
