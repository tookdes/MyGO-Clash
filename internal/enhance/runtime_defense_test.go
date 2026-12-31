package enhance

import (
	"errors"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestScriptPrivateSettingsAndInvalidResults(t *testing.T) {
	cfg := parse(t, `secret: private-token
external-controller: private-endpoint
external-controller-cors: {allow-origins: [private-origin]}
authentication: [private-login]
proxies: [{name: normal, password: subscription}]
`)
	before := cfg.Clone()
	out, logs, err := RunScript(t.Context(), `function main(c) {
		console.log(c);
		if (c.secret || c['external-controller'] || c.authentication || c['external-controller-cors']) throw 'leaked';
		return {Secret:'replaced', 'external-controller-tls':'bad', proxies:c.proxies};
	}`, cfg, "test")
	if err != nil || len(logs) != 1 || strings.Contains(logs[0].Message, "private-") || !strings.Contains(logs[0].Message, "subscription") {
		t.Fatalf("logs=%v err=%v", logs, err)
	}
	if !yamlx.Equal(out, before) || !yamlx.Equal(cfg, before) {
		t.Fatal("did not restore original settings")
	}
	for _, script := range []string{
		`async function main(c){return c}`,
		`function main(){return new Map()}`,
		`function main(){return new (class C {})}`,
		`function main(){return new Proxy({}, {})}`,
		`function main(){return {dns:new Set()}}`,
		`function main(){return {get x(){return 1}}}`,
		`function main(){let c={}; for(let i=0;i<20000;i++)c={x:c};return c}`,
		`function main(c){c.self=c;return c}`,
		`JSON.stringify=()=>"{}"; function main(){return new Date()}`,
	} {
		got, _, err := RunScript(t.Context(), script, cfg, "test")
		if !errors.Is(err, ErrScript) || got != cfg || !yamlx.Equal(cfg, before) {
			t.Errorf("%s: %v", script, err)
		}
	}
}

func TestInvalidExtensionsAndRuleSources(t *testing.T) {
	if _, err := ParseSeq([]byte("prepend: MATCH,DIRECT")); err == nil {
		t.Fatal("ignored malformed prepend")
	}
	cfg := yamlx.NewMap()
	if err := Merge(cfg, yamlx.MapOf("append-rules", "MATCH,DIRECT")); err == nil {
		t.Fatal("ignored malformed append-rules")
	}
	for _, u := range []string{"httpjunk://example.invalid", "https:///path", "http://:8080"} {
		ApplyRuleSets(cfg, []RuleSet{{ID: "test", Enabled: true, URL: u, Policy: "DIRECT"}})
		if cfg.Map("rule-providers").Has("user-test") || cfg.Has("rules") {
			t.Fatal(u)
		}
	}
}

func TestGuardRuntimeAppOnlyListeners(t *testing.T) {
	cfg := parse(t, `dns: {listen: ':53', nameserver: [1.1.1.1]}
iptables: {enable: true}
ntp: {write-to-system: true}
`)
	for _, key := range blockedRuntimeKeys {
		cfg.Set(key, "bad")
	}
	GuardRuntime(cfg)
	for _, key := range blockedRuntimeKeys {
		if cfg.Has(key) {
			t.Error(key)
		}
	}
	if cfg.Map("dns").Has("listen") || len(cfg.Map("dns").Slice("nameserver")) != 1 || cfg.Map("iptables").Value("enable") != false || cfg.Map("ntp").Value("write-to-system") != false {
		t.Fatal(cfg.ToStd())
	}
}
