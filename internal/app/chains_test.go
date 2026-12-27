package app

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

const chainFixture = `
proxies:
  - {name: 'Exit.+', dialer-proxy: Priority, password: DO_NOT_RENDER}
  - {name: Second, dialer-proxy: 'Exit.+'}
  - {name: HK}
  - {name: Backup}
proxy-groups:
  - {name: Priority, type: select, use: [Pool], proxies: [HK]}
proxy-providers:
  Pool: {type: http, url: 'https://secret.invalid/', override: {dialer-proxy: Backup}}
  Unloaded: {type: http, override: {dialer-proxy: HK}}
`

func chainRuntime(t *testing.T, rules ...config.ProxyChain) *profiles.Runtime {
	t.Helper()
	cfg, err := yamlx.Parse([]byte(chainFixture))
	if err != nil {
		t.Fatal(err)
	}
	rt := &profiles.Runtime{ProfileUID: "test", SubscriptionFronts: enhance.Dialers(cfg)}
	rt.Chains = enhance.ApplyProfileChains(cfg, rt.ProfileUID, chainRules(rules))
	return rt
}

func chainGet(t *testing.T, s *chainSnapshot, p, n string) chainRow {
	t.Helper()
	for _, r := range s.rows {
		if r.key == (chainKey{p, n}) {
			return r
		}
	}
	t.Fatalf("missing %s/%s: %+v", p, n, s.rows)
	return chainRow{}
}

func TestChainSourcesAndLiveProviderPaths(t *testing.T) {
	rt := chainRuntime(t)
	all := map[string]coreapi.Proxy{"Priority": {Type: "Selector", Now: "Tokyo"}}
	prov := map[string]coreapi.ProxyProvider{
		"Static":  {VehicleType: "Compatible", Proxies: []coreapi.Proxy{{Name: "Exit.+", DialerProxy: "Priority"}}},
		"Pool":    {VehicleType: "HTTP", Proxies: []coreapi.Proxy{{Name: "Tokyo", DialerProxy: "Backup"}}},
		"Another": {VehicleType: "HTTP", Proxies: []coreapi.Proxy{{Name: "Tokyo", DialerProxy: "HK"}}},
	}
	s := makeChainSnapshot(rt, all, prov)
	if !s.live || len(s.rows) != 5 {
		t.Fatalf("%+v", s.rows)
	}
	r := chainGet(t, s, "", "Second")
	if r.path != "Backup → Tokyo → Exit.+ → Second" || r.groups != "Priority → Tokyo" || r.source != "chainProfile" || !r.matches("tokyo") || !r.editable {
		t.Fatalf("path: %+v", r)
	}
	if r := chainGet(t, s, "Another", "Tokyo"); r.source != "chainProvider" || r.path != "HK → Tokyo" || r.editable {
		t.Fatalf("provider: %+v", r)
	}
	if r := chainGet(t, s, "Unloaded", ""); r.issue != "chainPending" || r.via != "HK" || r.path != "" {
		t.Fatalf("pending: %+v", r)
	}
	all["Priority"] = coreapi.Proxy{Type: "Selector", Now: "HK"}
	if r := chainGet(t, makeChainSnapshot(rt, all, prov), "", "Second"); r.path != "HK → Exit.+ → Second" {
		t.Fatalf("selection: %+v", r)
	}
	if len(rt.Chains.Catalog.Inline) > 0 || len(rt.SubscriptionFronts) != 2 {
		t.Fatal("snapshot modified runtime")
	}
	delete(prov, "Pool")
	s = makeChainSnapshot(rt, all, prov)
	if r := chainGet(t, s, "Pool", ""); r.issue != "chainPending" {
		t.Fatal("stale provider")
	}
}

func TestChainLiveEmptyProviderDoesNotReusePayload(t *testing.T) {
	rt := chainRuntime(t)
	rt.Chains.Catalog.Inline["Pool"] = map[string]string{"Backup": "HK"}
	s := makeChainSnapshot(rt, map[string]coreapi.Proxy{"Priority": {Now: "Backup"}}, map[string]coreapi.ProxyProvider{"Pool": {VehicleType: "Inline"}})
	if _, stale := s.nodes[chainKey{"Pool", "Backup"}]; stale || rt.Chains.Catalog.Inline["Pool"]["Backup"] != "HK" {
		t.Fatal("empty provider reused a filtered member or changed the original payload")
	}
	if r := chainGet(t, s, "Pool", ""); r.issue != "chainPending" {
		t.Fatalf("missing pending provider declaration: %+v", r)
	}
	if r := chainGet(t, s, "", "Exit.+"); r.issue != "chainUnknown" || r.path != "" {
		t.Fatalf("substituted a static proxy for a vanished provider member: %+v", r)
	}
}

func TestChainUnknownAndDynamicNeverAssumeDirect(t *testing.T) {
	rt := chainRuntime(t)
	// The cyclic selection must be a real static member, not a missing
	// provider node that happens to share a static proxy's name.
	rt.Chains.Catalog.Groups["Priority"] = []string{"HK", "Second"}
	rt.Chains.Risk = rt.Chains.Catalog.ChainRisks(rt.Chains.Fronts)
	for _, tc := range []struct {
		p    coreapi.Proxy
		want string
	}{
		{coreapi.Proxy{Type: "LoadBalance", Now: "HK"}, "chainDynamic"},
		{coreapi.Proxy{Type: "Selector"}, "chainUnknown"},
		{coreapi.Proxy{Type: "Selector", Now: "gone"}, "chainMissing"},
		{coreapi.Proxy{Type: "Selector", Now: "Second"}, "chainCycle"},
	} {
		s := makeChainSnapshot(rt, map[string]coreapi.Proxy{"Priority": tc.p}, nil)
		r := chainGet(t, s, "", "Exit.+")
		if r.issue != tc.want || r.path != "" {
			t.Fatalf("got %+v want %s", r, tc.want)
		}
	}
}

func TestChainAuthorityAndDynamicRisk(t *testing.T) {
	rule := config.ProxyChain{Match: "^Exit", Through: "Backup", Enabled: true, Replace: true, ProfileUID: "test"}
	rt := chainRuntime(t, rule)
	s := makeChainSnapshot(rt, nil, nil)
	if r := chainGet(t, s, "", "Exit.+"); r.source != "chainOverride" || r.original != "Priority" || r.path != "Backup → Exit.+" {
		t.Fatalf("override: %+v", r)
	}
	s = makeChainSnapshot(rt, map[string]coreapi.Proxy{"Exit.+": {DialerProxy: "HK"}}, nil)
	if r := chainGet(t, s, "", "Exit.+"); r.source != "chainRuntime" || r.path != "HK → Exit.+" || r.original != "Backup" {
		t.Fatalf("live mismatch: %+v", r)
	}
	rt = chainRuntime(t)
	delete(rt.Chains.Catalog.Providers, "Pool")
	prov := map[string]coreapi.ProxyProvider{"Pool": {VehicleType: "HTTP", Proxies: []coreapi.Proxy{{Name: "via", DialerProxy: "Second"}}}}
	s = makeChainSnapshot(rt, map[string]coreapi.Proxy{"Priority": {Now: "HK"}}, prov)
	if r := chainGet(t, s, "", "Exit.+"); r.issue != "chainRisk" || r.path != "HK → Exit.+" {
		t.Fatalf("possible loop: %+v", r)
	}
	s = makeChainSnapshot(rt, map[string]coreapi.Proxy{"Priority": {Now: "via"}}, prov)
	if r := chainGet(t, s, "", "Exit.+"); r.issue != "chainCycle" || r.path != "" {
		t.Fatalf("live cycle: %+v", r)
	}
}

func TestChainLocalConsentDoesNotSync(t *testing.T) {
	s := config.Defaults()
	private := config.ProxyChain{ProfileUID: "p", Match: "exit", Through: "private", Replace: true, Enabled: true}
	global := config.ProxyChain{Match: "global", Through: "front", Enabled: true}
	s.ProxyChains = []config.ProxyChain{global, private}
	items, ok := syncable(s)["proxyChains"].([]any)
	if !ok || len(items) != 1 || items[0].(map[string]any)["match"] != "global" || s.ProxyChains[1] != private {
		t.Fatal("scoped settings leaked or changed")
	}
	remote := config.ProxyChain{Match: "new", Through: "front", Enabled: true}
	merged := mergeGlobalChains(s.ProxyChains, []config.ProxyChain{remote, {ProfileUID: "p", Through: "wrong", Replace: true}})
	if !slices.Equal(merged, []config.ProxyChain{remote, private}) {
		t.Fatalf("bad merge: %+v", merged)
	}
	s.ProxyChains = mergeGlobalChains(merged, nil)
	empty, ok := syncable(s)["proxyChains"].([]any)
	if !ok || len(empty) != 0 || !slices.Equal(s.ProxyChains, []config.ProxyChain{private}) {
		t.Fatal("deleting the last global rule must sync an empty list and preserve the local rule")
	}
}

func TestChainPanelEditIsIsolated(t *testing.T) {
	rt := chainRuntime(t)
	rt.Chains.Catalog.Groups["Priority"] = []string{"HK", "Backup"}
	snapshot := ui.NewSignal(makeChainSnapshot(rt, map[string]coreapi.Proxy{"Priority": {Now: "HK"}}, map[string]coreapi.ProxyProvider{}))
	m := &mainUI{page: "proxies", st: config.Defaults(), a: &App{runtime: rt}}
	tt := ui.NewTester(func() {
		m.frame++
		m.ensure()
		c := ui.Current()
		c.SetTheme(m.pal.Theme)
		ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() { m.chainPanel(snapshot.Get, ui.NewSignal(false), func() {}) })
	}, 950, 720)
	tt.SetLocale("en")
	tt.Frame()
	tt.Advance(400 * time.Millisecond)
	click := func(s string) {
		t.Helper()
		if err := tt.Click(s); err != nil {
			t.Fatalf("%s: %v - %v", s, err, tt.Texts())
		}
		tt.Advance(350 * time.Millisecond)
	}
	contains := func(s string) bool {
		return slices.ContainsFunc(tt.Texts(), func(v string) bool { return strings.Contains(v, s) })
	}
	if !contains("HK → Exit.+") || contains("secret.invalid") || contains("DO_NOT_RENDER") {
		t.Fatal(tt.Texts())
	}
	click(locales.ChainOverrideAction())
	if !contains(`^Exit\.\+$`) {
		t.Fatalf("name not escaped: %v", tt.Texts())
	}
	click("Priority")
	click("Backup")
	if !contains(locales.ChainConflict()) || !contains("HK → Exit.+") {
		t.Fatalf("missing conflict: %v", tt.Texts())
	}
	click(locales.ChainReplace())
	if contains(locales.ChainConflict()) || !contains("Backup → Exit.+") {
		t.Fatalf("preview: %v", tt.Texts())
	}
	click(locales.CommonCancel())
	if len(m.st.ProxyChains) != 0 || rt.Chains.Fronts["Exit.+"] != "Priority" {
		t.Fatal("cancel mutated settings")
	}
	snapshot.Set(makeChainSnapshot(rt, map[string]coreapi.Proxy{"Priority": {Now: "Backup"}}, map[string]coreapi.ProxyProvider{}))
	tt.Frame()
	tt.Advance(300 * time.Millisecond)
	if !contains("Backup → Exit.+") || contains("HK → Exit.+") {
		t.Fatalf("stale selection: %v", tt.Texts())
	}
	if len(tt.Untracked()) > 0 || len(tt.OwnedWrites()) > 0 {
		t.Fatalf("reactivity: %v %v", tt.Untracked(), tt.OwnedWrites())
	}
}
