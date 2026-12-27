package profiles

import (
	"context"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/enhance"
)

func TestProfileChainRefreshAndUndo(t *testing.T) {
	m := newManager(t)
	ctx := context.Background()
	const raw = `proxies:
  - {name: exit, type: socks5, server: node.example, port: 1024, dialer-proxy: front}
  - {name: front, type: socks5, server: front.example, port: 1024}
  - {name: alternate, type: socks5, server: alt.example, port: 1024}
  - {name: changed, type: socks5, server: changed.example, port: 1024}
rules: ["MATCH,exit"]
`
	p, err := m.Create(ctx, NewProfile{Type: TypeLocal, Content: raw, Name: "first"})
	if err != nil {
		t.Fatal(err)
	}
	rules := []enhance.ProxyChain{{ProfileUID: p.UID, Match: "^exit$", Through: "alternate", Enabled: true}}
	check := func(original, via string) {
		t.Helper()
		rt, err := m.Generate(ctx, Inputs{Base: enhance.Base{ProxyChains: rules}})
		if err != nil {
			t.Fatal(err)
		}
		if rt.SubscriptionFronts["exit"] != original || rt.Chains.Catalog.Original["exit"] != original || enhance.Dialers(rt.Core)["exit"] != via || enhance.Dialers(rt.Display)["exit"] != via {
			t.Fatalf("want %s -> %s; got %+v", original, via, rt.Chains)
		}
	}
	check("front", "front")
	rules[0].Replace = true
	check("front", "alternate")
	content, err := m.Content(p.UID)
	if err != nil || string(content) != raw {
		t.Fatalf("mutated stored profile: %v", err)
	}
	if err := m.SetContent(p.UID, []byte(strings.Replace(raw, "dialer-proxy: front", "dialer-proxy: changed", 1))); err != nil {
		t.Fatal(err)
	}
	check("changed", "alternate")
	rules[0].Enabled = false
	check("changed", "changed")
	q, err := m.Create(ctx, NewProfile{Type: TypeLocal, Content: raw, Name: "other"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetCurrent(q.UID); err != nil {
		t.Fatal(err)
	}
	rules[0].Enabled = true
	check("front", "front")
}
