package app

import (
	"encoding/json"
	"reflect"
	"testing"

	mihomo "github.com/metacubex/mihomo/config"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestEasyTierMagicSnapshot(t *testing.T) {
	for _, mode := range []string{"system", "external"} {
		e := config.EasyTier{Mode: mode, MagicDNS: true, Active: "a", Profiles: []config.EasyTierProfile{{ID: "a", ConfigTOML: "hostname = 'test'"}}}
		m := new(easyTierManager)
		cold := meshInput(e, coreapi.EasyTierStatus{})
		if cold == nil || !cold.MagicDNS || len(cold.MagicHosts) != 0 {
			t.Fatal(mode, cold)
		}
		st := coreapi.EasyTierStatus{Source: mode, BackendState: "Running", IPv4: "10.5.2.1", NativePrefix: "10.5.2.0/24", Peers: []coreapi.EasyTierPeer{{Hostname: "nas", IPv4: "10.5.2.2"}}}
		routes := appliedRoutes{easyTier: meshInput(e, st)}
		cfg, err := m.coreConfig(e, routes)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(coreapi.ApplyRequest{EasyTier: cfg})
		if err != nil {
			t.Fatal(err)
		}
		var req coreapi.ApplyRequest
		if err := json.Unmarshal(payload, &req); err != nil || !reflect.DeepEqual(cfg, req.EasyTier) || cfg.DNS.Hosts["nas.et.net"].String() != "10.5.2.2" || cfg.External != (mode == "external") {
			t.Fatal(mode, string(payload), err)
		}
		st.Peers[0].Hostname = "new"
		if !sameMeshRoutes(routes.easyTier, meshInput(e, st)) {
			t.Fatal("name change requested a full apply")
		}
		st.Peers[0].IPv4 = "10.6.2.2"
		if sameMeshRoutes(routes.easyTier, meshInput(e, st)) {
			t.Fatal("new /32 not applied")
		}
		e.MagicDNS = false
		cfg, err = m.coreConfig(e, appliedRoutes{easyTier: meshInput(e, st)})
		if err != nil || cfg != nil && (mode == "system" || cfg.DNS != nil) {
			t.Fatal(mode, cfg, err)
		}
	}
}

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
		rt, err := a.profiles.Generate(t.Context(), profiles.Inputs{Base: enhance.Base{Mode: "rule", LogLevel: "info", MixedPort: 7897, Tun: enhance.Tun{Enable: true, Stack: "mixed", DNSMode: mode}}, DNS: yamlx.MapOf("enable", true, "use-hosts", false, "nameserver", []any{"rcode://refused"}), EasyTier: mesh})
		if err != nil {
			t.Fatal(err)
		}
		if mode == "" {
			enhance.AvoidStubDNS(rt.Core, []string{"192.0.2.53"})
		}
		if d := rt.Core.Map("dns"); d.Map("nameserver-policy").String("+.et.net") != "et://"+enhance.MeshDNSName || rt.Core.Map("hosts").Has("nas.et.net") {
			t.Fatal(mode, rt.Core.Map("hosts"))
		}
		data, err := yamlx.Marshal(rt.Core)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := mihomo.UnmarshalRawConfig(data)
		if err != nil || cfg.DNS.UseHosts {
			t.Fatalf("mode %q: hosts enabled or invalid: %v", mode, err)
		}
	}
}
