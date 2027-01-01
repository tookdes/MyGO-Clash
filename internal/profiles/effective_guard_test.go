package profiles

import (
	"slices"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestEffectiveCleanupRoutes(t *testing.T) {
	const auto = ", {name: Auto, type: url-test, proxies: [node]}"
	for _, tc := range []struct {
		name, members, extra, want string
	}{
		{"child first", "[Auto, gone, DIRECT]", auto, "Auto,DIRECT"},
		{"child promoted", "[gone, Auto]", auto, "Auto"},
		{"direct explicit", "[DIRECT, gone, node]", "", "DIRECT,node"},
		{"direct and child", "[DIRECT, gone, Auto]", auto, "DIRECT,Auto"},
		{"positive skips explicit", "[gone, node], filter: '^(?!node)'", "", "node"},
		{"unrelated exclusions", "[gone, node], exclude-filter: '^other$`^old', exclude-type: ss|Http", "", "node"},
		{"filtered child", "[gone, Auto, DIRECT], exclude-type: URLTest", auto, ""},
		{"excluded exit", "[gone, node, DIRECT], exclude-filter: '^node$'", "", ""},
		{"only direct", "[DIRECT, gone]", "", ""},
		{"promoted direct", "[gone, DIRECT, node]", "", ""},
		{"direct child", "[gone, Auto]", ", {name: Auto, type: select, proxies: [DIRECT, node]}", ""},
		{"selected direct", "[gone, node, DIRECT], default-selected: DIRECT", "", ""},
		{"empty", "[gone]", "", ""},
		{"cycle", "[gone, Auto]", ", {name: Auto, type: select, proxies: [node, custom]}", ""},
		{"missing provider", "[gone, node], use: [lost]", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseProfile([]byte(candidateNode + "proxy-groups: [{name: custom, type: select, proxies: " + tc.members + "}" + tc.extra + "]"))
			if err != nil {
				t.Fatal(err)
			}
			var warnings []enhance.LogEntry
			err = validateEffective(cfg, sourceMembers(yamlx.NewMap()), func(e enhance.LogEntry) { warnings = append(warnings, e) })
			if (err == nil) != (tc.want != "") {
				t.Fatalf("want %q, err=%v", tc.want, err)
			}
			if err == nil {
				got := cfg.Slice("proxy-groups")[0].(*yamlx.Map).Slice("proxies")
				if !slices.EqualFunc(got, strings.Split(tc.want, ","), func(a any, b string) bool { return a == b }) || len(warnings) != 1 {
					t.Fatalf("members=%v warnings=%v", got, warnings)
				}
			}
		})
	}
}

func TestRemoteOptionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"peer shadow", "proxies: [{name: wg, type: wireguard, peers: [{server: host, port: 443, Port: 80}]}]", false},
		{"ws shadow", "proxies: [{name: v, type: vmess, server: host, port: 443, ws-opts: {path: a, Path: b}}]", false},
		{"ws headers", "proxies: [{name: v, type: vmess, server: host, port: 443, ws-opts: {headers: {Host: a, host: b}}}]", true},
		{"node shadow", strings.Replace(candidateNode, "port: 1080", "port: 1080, PORT: 443", 1), false},
		{"dialer alias", strings.Replace(candidateNode, "port: 1080", "port: 1080, dialer_proxy: node, Dialer-Proxy: DIRECT", 1), false},
		{"global node", strings.Replace(candidateNode, "name: node", "name: GLOBAL", 1), false},
		{"custom global", candidateNode + "proxy-groups: [{name: GLOBAL, type: select, proxies: [node]}]", true},
		{"group aliases", candidateNode + "proxy-groups: [{name: g, type: select, Proxies: [node], PROXIES: [DIRECT]}]", false},
		{"relay", candidateNode + "proxy-groups: [{name: g, type: relay, proxies: [node]}]", false},
		{"invalid filter", candidateNode + "proxy-groups: [{name: g, type: select, include-all: true, Filter: 'ok`('}]", false},
		{"invalid exclusion", candidateNode + "proxy-groups: [{name: g, type: select, proxies: [node], exclude-filter: '['}]", false},
		{"provider filter", "proxy-providers: {p: {type: file, path: x, Filter: '('}}", false},
		{"provider override", "proxy-providers: {p: {type: file, path: x, override: {udp: true, UDP: false}}}", false},
		{"inline payload", "proxy-providers: {p: {type: inline, payload: [{name: node, Name: other, type: http, server: host, port: 80}]}}", false},
		{"rule provider", candidateNode + "rule-providers: {p: {type: file, path: x, Path: y}}", false},
		{"named maps", candidateNode + "proxy-providers: {P: {type: file, path: x, header: {X: [a], x: [b]}}, p: {type: file, path: y}}\nhosts: {Node: localhost, node: localhost}\nproxy-groups: [{name: g, type: select, use: [P, p], Filter: '(?=node)', custom: 1, Custom: 2}]", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseProfile([]byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if err = validateRefresh(cfg); (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
}

func TestRemoteEffectiveCatchAll(t *testing.T) {
	for _, tc := range []struct {
		name, mode, source, extension string
		valid, guarded                bool
	}{
		{"node feed", "rule", "", "", true, true},
		{"node feed with quick rules", "rule", "", "DOMAIN,local,DIRECT", true, true},
		{"explicit empty", "rule", "rules: []", "", true, true},
		{"missing", "rule", "rules: ['DOMAIN,example.org,node']", "", false, false},
		{"pass", "rule", "rules: ['MATCH,PASS']", "", false, false},
		{"local fallback", "rule", "rules: ['DOMAIN,example.org,node']", "MATCH,node", true, false},
		{"pass then reject", "rule", "rules: ['MATCH,PASS', 'MATCH,REJECT']", "", true, false},
		{"explicit direct", "rule", "rules: ['MATCH,DIRECT']", "", true, false},
		{"subrule only", "rule", "sub-rules: {p: ['MATCH,node']}\nrules: ['SUB-RULE,(NETWORK,TCP),p']", "", false, false},
		{"global", "global", "rules: ['DOMAIN,example.org,node']", "", false, false},
		{"direct", "direct", "rules: []", "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseProfile([]byte(candidateNode + tc.source))
			if err != nil {
				t.Fatal(err)
			}
			source := sourceMembers(cfg)
			cfg.Set("mode", tc.mode)
			if tc.extension != "" {
				cfg.Set("rules", append(cfg.Slice("rules"), tc.extension))
			}
			before := len(cfg.Slice("rules"))
			err = validateEffective(cfg, source, nil)
			rules := cfg.Slice("rules")
			if (err == nil) != tc.valid || (len(rules) > before && rules[before] == "MATCH,REJECT") != tc.guarded {
				t.Fatalf("rules=%v err=%v", rules, err)
			}
		})
	}
}
