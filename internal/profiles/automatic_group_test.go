package profiles

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	mihomo "github.com/metacubex/mihomo/config"
	_ "github.com/metacubex/mihomo/hub/executor"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestAutoChildAfterExtensionCleanup(t *testing.T) {
	const nodes = `proxies:
  - {name: US-2, type: socks5, server: 192.0.2.2, port: 1080}
  - {name: HK-1, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: US-1, type: socks5, server: 192.0.2.3, port: 1080}
  - {name: Local, type: direct}
`
	for _, tc := range []struct{ name, opt, want string }{
		{"all", "include-all: true, filter: '^US'", "US-1,US-2"},
		{"filtered", "include-all-proxies: true, filter: 'HK|US', exclude-filter: '2$'", "HK-1,US-1"},
		{"lookahead", "include-all-proxies: true, filter: '^(?!Local)'", "HK-1,US-1,US-2"},
		{"split", "include-all: true, filter: '^US`^HK'", "HK-1,US-1,US-2"},
		{"exclude type", "include-all: true, exclude-type: Direct", "HK-1,US-1,US-2"},
		{"empty", "include-all: true, filter: '^other$'", ""},
		{"negative", "include-all: true, filter: '^US', exclude-type: Socks5", ""},
		{"direct", "include-all: true", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseProfile([]byte(nodes + "proxy-groups: [{name: auto, type: url-test, " + tc.opt + "}, {name: outer, type: select, proxies: [gone, auto, DIRECT]}]\nrules: ['MATCH,outer']"))
			if err != nil {
				t.Fatal(err)
			}
			err = validateEffective(cfg, sourceMembers(yamlx.NewMap()), nil)
			if (err == nil) != (tc.want != "") {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
			if err != nil {
				return
			}
			if cfg.Slice("proxy-groups")[0].(*yamlx.Map).Has("proxies") {
				t.Fatal("inferred members leaked into YAML")
			}
			enhance.GuardRuntime(cfg)
			data, err := yamlx.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := mihomo.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			group := parsed.Proxies["auto"].Adapter().(*outboundgroup.URLTest)
			var names []string
			for _, p := range group.GetProxies(false) {
				names = append(names, p.Name())
			}
			if strings.Join(names, ",") != tc.want || parsed.Proxies["outer"].Adapter().(*outboundgroup.Selector).Now() != "auto" {
				t.Fatal(names)
			}
		})
	}
}

func TestUnchangedDynamicSiblingAfterCleanup(t *testing.T) {
	const raw = "proxies: [{name: HK, type: socks5, server: 192.0.2.1, port: 1080}]\nproxy-providers: {P: {type: http, url: 'https://example.com/feed', interval: 3600}}\nproxy-groups: [{name: child, type: select, proxies: [HK], use: [P], filter: 'HK`US'}, {name: parent, type: %s, proxies: [%s]}]\nrules: ['MATCH,parent']\n"
	for _, tc := range []struct {
		kind, members string
		valid         bool
	}{{"select", "gone, HK, child", true}, {"select", "gone, child, HK", false}, {"url-test", "gone, HK, child", false}} {
		cfg, err := parseProfile([]byte(fmt.Sprintf(raw, tc.kind, tc.members)))
		if err != nil {
			t.Fatal(err)
		}
		err = validateEffective(cfg, sourceMembers(yamlx.NewMap()), nil)
		if (err == nil) != tc.valid {
			t.Errorf("%s %s: %v", tc.kind, tc.members, err)
		}
	}
}

func TestInlineProviderAfterCleanup(t *testing.T) {
	for _, tt := range []struct{ name, provider, group, want string }{
		{"inline only", ", exclude-type: direct", "use: [P]", "HK,US"},
		{"cleanup self", ", exclude-filter: Local", "proxies: [gone], use: [P]", "HK,US"},
		{"multi filter", ", filter: 'US`HK'", "include-all-providers: true, filter: 'HK`US'", "HK,US"},
		{"override prefix", ", override: {additional-prefix: 'node-'}", "use: [P], filter: '^node-US'", "node-US"},
		{"group exclusion", "", "use: [P], exclude-type: Direct, exclude-filter: HK", "US"},
		{"unfiltered direct", "", "use: [P]", ""},
		{"group empty", ", filter: HK", "use: [P], filter: US", ""},
		{"group type empty", ", exclude-type: direct", "use: [P], exclude-type: Socks5", ""},
		{"provider empty", ", filter: absent", "use: [P]", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := "proxy-providers: {P: {type: inline, payload: [{name: HK, type: socks5, server: 192.0.2.1, port: 1080}, {name: Local, type: direct}, {name: US, type: socks5, server: 192.0.2.2, port: 1080}]" + tt.provider + "}}\nproxy-groups: [{name: auto, type: url-test, " + tt.group + "}, {name: outer, type: select, proxies: [gone, auto, DIRECT]}]\nrules: ['MATCH,outer']\n"
			cfg, err := parseProfile([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			err = validateEffective(cfg, sourceMembers(yamlx.NewMap()), nil)
			if (err == nil) != (tt.want != "") {
				t.Fatal(tt.want, err)
			}
			if err != nil {
				return
			}
			enhance.GuardRuntime(cfg)
			data, err := yamlx.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := mihomo.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			group := parsed.Proxies["auto"].Adapter().(*outboundgroup.URLTest)
			var names []string
			for _, p := range group.GetProxies(false) {
				names = append(names, p.Name())
			}
			if strings.Join(names, ",") != tt.want || parsed.Proxies["outer"].Adapter().(*outboundgroup.Selector).Now() != "auto" {
				t.Fatal("provider selection mismatch", names)
			}
		})
	}
}

func TestFeedModesAfterRestart(t *testing.T) {
	for _, mode := range []string{"rule", "global", "direct"} {
		for _, tc := range []struct {
			raw   string
			valid bool
		}{{"", true}, {"rules: []", true}, {"RULES: ['MATCH,node']", true}, {"rules: ['DOMAIN,test.invalid,node']", false}, {"rules: ['MATCH,PASS']", false}} {
			t.Run(fmt.Sprintf("%s/%s", mode, tc.raw), func(t *testing.T) {
				m := newManager(t)
				m.CandidateInputs = func(string) Inputs { return Inputs{Base: enhance.Base{Mode: mode}} }
				u, _ := candidateServer(t, candidateNode+tc.raw)
				p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: u})
				if (err == nil) != tc.valid {
					t.Fatalf("inconsistent admission: %v", err)
				}
				if !tc.valid {
					// test.10 could already have admitted this in Global mode.
					p = Profile{UID: "legacy", Type: TypeRemote, URL: u}
					if err := m.UpsertItem(&p, p.UID, []byte(candidateNode+tc.raw)); err != nil {
						t.Fatal(err)
					}
					if err := m.SetCurrent(p.UID); err != nil {
						t.Fatal(err)
					}
				} else {
					storeConfirm(t, m, storeRuntime(t, m))
				}
				m, err = Open(m.dir, m.sealer)
				if err != nil {
					t.Fatal(err)
				}
				for _, next := range []string{"rule", "global", "direct"} {
					rt, err := m.Generate(t.Context(), Inputs{Base: enhance.Base{Mode: next}})
					if err != nil {
						t.Fatal(next, err)
					}
					rules := rt.Core.Slice("rules")
					want := "MATCH,REJECT"
					if strings.HasPrefix(tc.raw, "RULES:") {
						want = "MATCH,node"
					}
					if len(rules) == 0 || rules[len(rules)-1] != want || rt.Core.Has("RULES") {
						t.Fatal(next, rules)
					}
				}
			})
		}
	}
}

func TestFeedCannotSetLANLogin(t *testing.T) {
	m := newManager(t)
	u, _ := candidateServer(t, candidateNode+"authentication: ['remote:secret']\nskip-auth-prefixes: ['0.0.0.0/0']\n")
	if _, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: u}); err != nil {
		t.Fatal(err)
	}
	for _, auth := range [][]string{nil, {"device:only"}} {
		rt, err := m.Generate(t.Context(), Inputs{Base: enhance.Base{AllowLAN: true, LANAuth: auth}})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.EqualFunc(rt.Core.Slice("authentication"), auth, func(a any, b string) bool { return a == b }) || slices.Contains(rt.Core.Slice("skip-auth-prefixes"), any("0.0.0.0/0")) {
			t.Fatal("remote feed supplied listener credentials or exclusions")
		}
	}
}
