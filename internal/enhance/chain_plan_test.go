package enhance

import (
	"maps"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestChainPlanPreservesSources(t *testing.T) {
	cfg, err := yamlx.Parse([]byte(`
proxies:
 - {name: A, dialer-proxy: B}
 - {name: B}
 - {name: C}
 - {name: 'A['}
proxy-providers:
 P: {type: inline, dialer-proxy: C, override: {dialer-proxy: B}, payload: [{name: A, dialer-proxy: C}]}
 Q: {type: inline, payload: [{name: node, dialer-proxy: B}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	c := ChainInventory(cfg)
	if c.Providers["P"] != "B" || c.Inline["P"]["A"] != "B" || c.Inline["Q"]["node"] != "B" {
		t.Fatalf("wrong precedence: %+v", c)
	}
	rules := []ProxyChain{{Match: "^A", Through: "C", Enabled: true, Replace: true}}
	p := c.Plan("p", rules)
	if p.Reports[0].Protected != 1 || p.Reports[0].Applied != 1 || p.Fronts["A"] != "B" {
		t.Fatalf("global consent leaked: %+v", p)
	}
	rules[0].ProfileUID = "p"
	if other := c.Plan("other", rules); !maps.Equal(other.Fronts, c.Original) {
		t.Fatal("applied to another profile")
	}
	rules = append(rules, ProxyChain{Match: "A[", Through: "B", Enabled: true}, ProxyChain{Match: "A", Through: "unknown", Enabled: true})
	p = c.Plan("p", rules)
	if !p.Reports[1].Literal || !p.Reports[2].Missing || p.Fronts["A["] != "B" || p.Fronts["A"] != "C" {
		t.Fatalf("preview: %+v", p)
	}
	if !maps.Equal(Dialers(cfg), map[string]string{"A": "B"}) {
		t.Fatal("dry run mutated source")
	}
	applied := ApplyProfileChains(cfg, "p", rules)
	if !maps.Equal(applied.Fronts, p.Fronts) || !maps.Equal(Dialers(cfg), p.Fronts) {
		t.Fatalf("preview differs from apply: %+v", applied)
	}
	if got := cfg.Map("proxy-providers").Map("P").Map("override").String("dialer-proxy"); got != "B" {
		t.Fatal("modified provider")
	}
}

func TestChainPlanRejectsNestedLoops(t *testing.T) {
	cfg, err := yamlx.Parse([]byte(`
proxies:
 - {name: Landing, dialer-proxy: Safe}
 - {name: Safe}
 - {name: Other}
proxy-groups:
 - {name: Outer, proxies: [Inner]}
 - {name: Inner, proxies: [Safe, Landing]}
 - {name: Auto, include-all-proxies: true}
 - {name: Excluded, include-all-proxies: true, exclude-filter: '^Landing$'}
 - {name: Filtered, include-all-proxies: true, filter: '^Safe$'}
 - {name: Subscription, use: [remote]}
 - {name: Nested, use: [inline]}
 - {name: Empty, proxies: [Safe], empty-fallback: Landing}
proxy-providers:
 remote: {type: http, override: {dialer-proxy: Landing}}
 inline: {type: inline, payload: [{name: x, dialer-proxy: Landing}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	c := ChainInventory(cfg)
	for _, front := range []string{"Landing", "Inner", "Outer", "Auto", "Subscription", "Nested", "Empty"} {
		p := c.Plan("p", []ProxyChain{{Match: "^Landing$", Through: front, ProfileUID: "p", Enabled: true, Replace: true}})
		if p.Reports[0].Blocked != 1 || p.Fronts["Landing"] != "Safe" || len(p.Owner) != 0 {
			t.Fatalf("%s: %+v", front, p)
		}
	}
	p := c.Plan("p", []ProxyChain{{Match: "Landing", Through: "Filtered", ProfileUID: "p", Enabled: true, Replace: true}})
	if p.Fronts["Landing"] != "Filtered" || p.Risk["Landing"] {
		t.Fatalf("false loop: %+v", p)
	}
	p = c.Plan("p", []ProxyChain{{Match: "Landing", Through: "Excluded", ProfileUID: "p", Enabled: true, Replace: true}, {Match: "Landing", Through: "Outer", ProfileUID: "p", Enabled: true, Replace: true}})
	if p.Fronts["Landing"] != "Excluded" || p.Reports[0].Applied != 1 || p.Reports[1].Blocked != 1 {
		t.Fatalf("lost earlier safe rule: %+v", p)
	}
	p = c.Plan("p", []ProxyChain{{Match: "Landing", Through: "Other", ProfileUID: "p", Enabled: true, Replace: true}, {Match: "Other", Through: "Landing", Enabled: true}})
	if !maps.Equal(p.Fronts, c.Original) || len(p.Owner) > 0 {
		t.Fatalf("overrides should roll back together: %+v", p)
	}
}

func TestNoLocalRuleNeverStripsSubscriptionLoop(t *testing.T) {
	cfg, err := yamlx.Parse([]byte(`proxies: [{name: A, dialer-proxy: B}, {name: B, dialer-proxy: A}]`))
	if err != nil {
		t.Fatal(err)
	}
	before := Dialers(cfg)
	p := ApplyChains(cfg, nil)
	if !maps.Equal(before, Dialers(cfg)) || !p.Risk["A"] || !p.Risk["B"] {
		t.Fatalf("silently made a broken chain direct: %+v", p)
	}
}
