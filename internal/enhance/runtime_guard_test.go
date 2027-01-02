package enhance

import (
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	mihomo "github.com/metacubex/mihomo/config"
	_ "github.com/metacubex/mihomo/hub/executor" // register the rule parser; never apply the config
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestProfileAndExtensionCannotSupplyTunDescriptor(t *testing.T) {
	cfg, err := yamlx.Parse([]byte("tun: {enable: true, file-descriptor: 8}\n"))
	if err != nil {
		t.Fatal(err)
	}
	b := Base{Mode: "rule", LogLevel: "warning", Tun: Tun{Enable: true, Stack: "gvisor"}}
	ApplyBase(cfg, b)
	if cfg.Map("tun").Has("file-descriptor") {
		t.Fatal("profile descriptor retained")
	}
	owned := b.Capture(cfg, nil)
	cfg.Map("tun").Set("file-descriptor", int64(9))
	if len(owned.Changed(cfg)) == 0 {
		t.Fatal("extension descriptor not detected")
	}
	owned.Enforce(cfg)
	data, err := yamlx.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := mihomo.UnmarshalRawConfig(data)
	if err != nil || !raw.Tun.Enable || raw.Tun.FileDescriptor != 0 {
		t.Fatal("unexpected TUN settings", err)
	}
}

func TestGuardTunIPTablesWithMihomo(t *testing.T) {
	cfg, err := yamlx.Parse([]byte("tun: {enable: true}\niptables: {enable: true, inbound-interface: eth0}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(GuardRuntime(cfg)) != 1 || len(GuardRuntime(cfg)) != 0 {
		t.Fatal("expected a single warning when disabling iptables")
	}
	data, err := yamlx.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := mihomo.UnmarshalRawConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if !raw.Tun.Enable || raw.IPTables.Enable || raw.IPTables.InboundInterface != "eth0" {
		t.Fatalf("unexpected TUN/iptables settings: %s", data)
	}
}

func TestGuardEmptyGroupsWithMihomo(t *testing.T) {
	cfg, err := yamlx.Parse([]byte(`
profile: {store-selected: false, store-fake-ip: false}
proxy-providers:
  nodes:
    type: inline
    payload: [{name: live, type: socks5, server: 192.0.2.1, port: 1080}]
proxies: [{name: backup, type: socks5, server: 192.0.2.2, port: 1080}]
proxy-groups:
  - {name: empty, type: select, use: [nodes], filter: '^missing$'}
  - {name: all, type: select, include-all: true, filter: '^missing$'}
  - {name: providers, type: select, include-all-providers: true, filter: '^missing$', empty-fallback: ''}
  - {name: proxiesOnly, type: select, include-all-proxies: true, filter: '^missing$'}
  - {name: excluded, type: select, proxies: [backup], exclude-filter: '^backup$'}
  - {name: normal, type: select, use: [nodes]}
  - {name: mixed, type: select, proxies: [DIRECT], use: [nodes]}
  - {name: custom, type: select, use: [nodes], filter: '^missing$', empty-fallback: backup}
  - {name: explicit, type: select, use: [nodes], filter: '^missing$', Empty-Fallback: DIRECT}
  - {name: compatible, type: select, use: [nodes], filter: '^missing$', empty-fallback: COMPATIBLE}
rule-providers:
  local: {type: inline, behavior: domain, payload: [example.invalid]}
rules: ['RULE-SET,local,normal', 'MATCH,DIRECT']
`))
	if err != nil {
		t.Fatal(err)
	}
	parse := func() *mihomo.Config {
		t.Helper()
		data, err := yamlx.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := mihomo.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	before := parse().Proxies["empty"].Adapter().(*outboundgroup.Selector).GetProxies(false)
	if len(before) != 1 || before[0].Name() != "COMPATIBLE" {
		t.Fatalf("unexpected upstream default: %v", before)
	}
	if _, ok := before[0].Adapter().(*outbound.Direct); !ok {
		t.Fatalf("COMPATIBLE adapter: %T", before[0].Adapter())
	}
	GuardRuntime(cfg)
	after := parse()
	for name, want := range map[string]string{
		"empty": "REJECT", "all": "REJECT", "providers": "REJECT", "proxiesOnly": "REJECT", "excluded": "REJECT",
		"normal": "live", "mixed": "DIRECT", "custom": "backup", "explicit": "DIRECT", "compatible": "COMPATIBLE",
	} {
		group := after.Proxies[name].Adapter().(*outboundgroup.Selector)
		if got := group.Now(); got != want {
			t.Errorf("%s selected %s, want %s", name, got, want)
		}
	}
	if len(after.Rules) != 2 || after.RuleProviders["local"] == nil {
		t.Fatal("rule provider or fallthrough rule lost")
	}
}
