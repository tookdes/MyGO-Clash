package profiles

import (
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/enhance"
)

func TestFeedAuxiliaryTargets(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"public provider", "proxy-providers: {pool: {type: http, url: 'https://pool.example.org/nodes', path: ./pool/list.yaml}}", true},
		{"explicit origin", "rule-providers: {r: {type: http, url: 'http://127.0.0.1:8081/r'}}", true},
		{"other port", "rule-providers: {r: {type: http, url: 'http://127.0.0.1:8082/r'}}", false},
		{"private probe", "proxy-groups: [{name: Auto, URL: 'http://[::ffff:10.1.2.3]/ping'}]", false},
		{"health check", "proxy-providers: {pool: {Health-Check: {URL: 'http://localhost./probe'}}}", false},
		{"link local", "proxy-providers: {pool: {type: http, url: 'https://169.254.1.2/example'}}", false},
		{"local resource", "rule-providers: {r: {type: file, path: '/local/rules.yaml'}}", false},
		{"relative", "proxy-providers: {p: {type: file, path: 'a/../b'}}", false},
		{"windows", `proxy-providers: {p: {type: file, path: 'C:\test\nodes.yaml'}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseProfile([]byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if err := checkFeedTargets(cfg, "http://127.0.0.1:8081/feed"); (err == nil) != tc.valid {
				t.Fatal(err)
			}
		})
	}
}

func TestRemoteListenerOwnership(t *testing.T) {
	m := newManager(t)
	u, serve := candidateServer(t, candidateNode+"bind-address: 192.0.2.4\nrules: ['MATCH,node']\n")
	p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: u})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetContent(GlobalMerge, []byte(`bind-address: 192.0.2.8
authentication: ['other:other']
skip-auth-prefixes: ['0.0.0.0/0']
tun: {Enable: true, ROUTE_ADDRESS: [0.0.0.0/0]}
dns: {ENABLE: false, Listen: ':53'}
`)); err != nil {
		t.Fatal(err)
	}
	for _, allow := range []bool{false, true} {
		rt, err := m.Generate(t.Context(), Inputs{Base: enhance.Base{Mode: "rule", AllowLAN: allow, MixedPort: 7897}})
		if err != nil {
			t.Fatal(err)
		}
		want := "127.0.0.1"
		if allow {
			want = "*"
		}
		cfg := rt.Core
		if cfg.String("bind-address") != want || cfg.Has("authentication") || cfg.Has("skip-auth-prefixes") || cfg.Map("tun").Has("Enable") || cfg.Map("tun").Has("ROUTE_ADDRESS") || cfg.Map("dns").Has("ENABLE") || cfg.Map("dns").Has("Listen") {
			t.Fatal("extension changed an app-owned listener")
		}
	}
	serve(candidateNode + "proxy-groups: [{name: Auto, type: url-test, proxies: [node], url: 'http://[::1]/probe'}]")
	if _, err := m.Update(t.Context(), p.UID, nil); err == nil {
		t.Fatal("unsafe auxiliary target accepted on refresh")
	}
	if _, err := m.Generate(t.Context(), Inputs{}); err != nil {
		t.Fatal("previous subscription was displaced", err)
	}
}
