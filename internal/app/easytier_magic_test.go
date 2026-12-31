package app

import (
	"testing"

	mihomo "github.com/metacubex/mihomo/config"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestEasyTierMagicNamesStayLocalAcrossDNSModes(t *testing.T) {
	a, _ := startupApp(t, nil)
	st := coreapi.EasyTierStatus{Source: "system", BackendState: "Running", IPv4: "10.5.2.1", NativePrefix: "10.5.2.0/24", Hostname: "me", Peers: []coreapi.EasyTierPeer{
		{Hostname: "NAS.et.net.", IPv4: "10.5.2.2"}, {Hostname: "different.example", IPv4: "10.5.2.4"},
		{Hostname: "conflict", IPv4: "10.5.2.3"}, {Hostname: "CONFLICT", IPv4: "10.5.2.5"}, {Hostname: "conflict", IPv4: "10.5.2.3"},
		{Hostname: "public", IPv4: "203.0.113.1"}, {Hostname: "*.et.net", IPv4: "10.5.2.6"},
	}}
	mesh := meshInput(config.EasyTier{Mode: "system", MagicDNS: true}, st)
	if mesh == nil || len(mesh.MagicHosts) != 2 {
		t.Fatal(mesh)
	}
	for _, mode := range []string{"native", ""} {
		rt, err := a.profiles.Generate(t.Context(), profiles.Inputs{Base: enhance.Base{Mode: "rule", LogLevel: "info", MixedPort: 7897, Tun: enhance.Tun{Enable: true, Stack: "mixed", DNSMode: mode}}, EasyTier: mesh})
		if err != nil {
			t.Fatal(err)
		}
		if mode == "" {
			enhance.AvoidStubDNS(rt.Core, []string{"192.0.2.53"})
		}
		if d := rt.Core.Map("dns"); d.Map("nameserver-policy").String("+.et.net") != "rcode://name_error" || rt.Core.Map("hosts").String("nas.et.net") != "10.5.2.2" {
			t.Fatal(mode, rt.Core.Map("hosts"))
		}
		data, err := yamlx.Marshal(rt.Core)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := mihomo.UnmarshalRawConfig(data)
		if err != nil || !cfg.DNS.UseHosts {
			t.Fatalf("mode %q: hosts disabled or invalid: %v", mode, err)
		}
	}
}
