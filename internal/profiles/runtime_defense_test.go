package profiles

import (
	"errors"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestRuntimeExtensionBoundaries(t *testing.T) {
	m := newManager(t)
	_, err := m.Create(t.Context(), NewProfile{Type: TypeLocal, Name: "guard", Content: sub + `listeners: [{type: mixed, port: 1234}]
external-ui-url: https://example.invalid/
tls: {custom-certifactes: [untrusted]}
geox-url: {asn: https://example.invalid/}
dns: {listen: ':53', use-hosts: true, nameserver: [1.1.1.1]}
tun: {route-address: [192.0.2.0/24], inet4-route-exclude-address: [0.0.0.0/0]}
`})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetContent(GlobalMerge, []byte(`tunnels: [bad]
external-ui: bad
external-controller-pipe: bad
tun: {auto-redirect: true, route-exclude-address-set: [bad]}
dns: {listen: ':54', use-hosts: true, enable: false}
`)); err != nil {
		t.Fatal(err)
	}
	if err := m.SetContent(GlobalScript, []byte(`function main(c) {
		if(c.secret || c['external-controller']) throw 'private settings';
		if(c.tls) throw 'unexpected TLS settings';
		c.tls={'custom-certifactes':['bad']}; c.TLS={'custom-certificates':['bad']};
		c['GEOX-URL']={asn:'bad'};
		c['geox-url'].asn = 'bad'; c['geo-auto-update']=true;
		c['external-controller-unix']='bad'; c['tuic-server']={enable:true};
		c['tcp-concurrent']=false; c['interface-name']='bad'; c['find-process-mode']='off';
		c.tun['route-exclude-address']=['0.0.0.0/0']; c.dns.listen=':55';
		c['rule-providers']={'user-safe':{url:'bad'}};
		return c;
	}`)); err != nil {
		t.Fatal(err)
	}
	in := Inputs{Base: enhance.Base{Mode: "rule", Secret: "private", ExternalController: "127.0.0.1:9090", TCPConcurrent: true, Interface: "eth0", FindProcessMode: "strict", Tun: enhance.Tun{Enable: true, AutoRoute: true, Stack: "mixed"}, RuleSets: []enhance.RuleSet{{ID: "safe", URL: "https://rules.invalid/list", Policy: "REJECT", Behavior: "domain", Enabled: true}}}}
	for _, listen := range []string{"", "127.0.0.1:1053"} {
		in.DNS = yamlx.MapOf("dns", yamlx.MapOf("listen", listen, "use-hosts", false))
		rt, err := m.Generate(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		for _, cfg := range []*yamlx.Map{rt.Display, rt.Core} {
			for _, key := range []string{"tls", "TLS", "GEOX-URL", "listeners", "tunnels", "external-ui", "external-ui-url", "external-controller-pipe", "external-controller-unix", "tuic-server"} {
				if cfg.Has(key) {
					t.Error(key)
				}
			}
			for _, key := range []string{"route-address", "route-exclude-address", "route-exclude-address-set", "inet4-route-exclude-address", "auto-redirect"} {
				if cfg.Map("tun").Has(key) {
					t.Error(key)
				}
			}
			d := cfg.Map("dns")
			if d.String("listen") != listen || d.Value("enable") != true || d.Value("use-hosts") != false || !yamlx.Equal(d.Slice("nameserver"), []any{"1.1.1.1"}) {
				t.Fatal(d.ToStd())
			}
			if !strings.HasPrefix(cfg.Map("geox-url").String("asn"), "https://github.com/") || cfg.Value("geo-auto-update") != false || cfg.Value("tcp-concurrent") != true || cfg.String("secret") != in.Base.Secret || cfg.String("interface-name") != "eth0" || cfg.String("find-process-mode") != "strict" || cfg.Map("rule-providers").Map("user-safe").String("url") != in.Base.RuleSets[0].URL {
				t.Fatal("app settings were replaced")
			}
		}
	}
	if err := m.SetContent(GlobalScript, []byte(`async function main(c){return c}`)); err != nil {
		t.Fatal(err)
	}
	if rt, err := m.Generate(t.Context(), in); rt != nil || !errors.Is(err, enhance.ErrScript) || !strings.Contains(err.Error(), GlobalScript) {
		t.Fatalf("unexpected runtime or error: %v", err)
	}
}
