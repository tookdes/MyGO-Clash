package app

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"testing"

	mihomo "github.com/metacubex/mihomo/config"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestMeshNativePrefixAndPeerChurn(t *testing.T) {
	e := config.EasyTier{Mode: "external", Active: "home", Profiles: []config.EasyTierProfile{{ID: "home", ConfigTOML: `ipv4 = '10.1.2.3/22'
peer = [{uri='tcp://198.51.100.42:11010'}, {uri='udp://127.0.0.1:11010'}] # inline
[network_identity]
uri='tcp://203.0.113.77:1'`}}}
	st := coreapi.EasyTierStatus{Source: "external", BackendState: "Running", IPv4: "10.1.2.3", NativePrefix: "10.1.0.0/22", Routes: []string{"127.0.0.2/8", "0.0.0.0/0", "169.254.0.0/16", "225.0.0.0/8", "10.1.2.0/24", "192.168.6.9/24", "malformed"}}
	before := meshInput(e, st)
	if before == nil || before.NativePrefix != "10.1.0.0/22" || !slices.Equal(before.Routes, []string{"10.1.0.0/22", "192.168.6.0/24", "198.51.100.42/32"}) {
		t.Fatalf("bad initial routes: %+v", before)
	}
	if _, _, err := enhance.MeshPrefixes(nil, *before); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"10.1.1.5", "10.1.2.9", "192.168.6.11", "127.0.0.2", "169.254.5.7", "224.0.0.22"} {
		st.Peers = append(st.Peers, coreapi.EasyTierPeer{IPv4: ip})
		if !reflect.DeepEqual(before, meshInput(e, st)) {
			t.Fatalf("redundant reload for %s", ip)
		}
	}
	st.Peers = append(st.Peers, coreapi.EasyTierPeer{IPv4: "10.1.8.9"})
	if !slices.Contains(meshInput(e, st).Routes, "10.1.8.9/32") {
		t.Fatal("dropped out-of-subnet peer")
	}
}

func TestEasyTierServiceGate(t *testing.T) {
	a := &App{}
	st := config.Defaults()
	st.EasyTier = config.EasyTier{Mode: "external", Active: "a", Profiles: []config.EasyTierProfile{{ID: "a", ConfigTOML: "dhcp=true"}}}
	for _, tc := range []struct {
		core   string
		svc    ServiceState
		action string
	}{
		{"auto", ServiceState{}, "install-service"},
		{"auto", ServiceState{Installed: true, Outdated: true}, "repair-service"},
		{"sidecar", ServiceState{Installed: true}, "open-advanced"},
	} {
		a.state.Service = tc.svc
		st.CoreMode = tc.core
		e, n := a.effectiveEasyTier(st)
		if e.Mode != "off" || n == nil || n.Action != tc.action || st.Tun.Enabled {
			t.Fatalf("bad service gate: %+v %+v", e, n)
		}
	}
	for _, raw := range []string{"hostname='forwarder'", "dhcp=true\n[flags]\nno_tun=true"} {
		st.EasyTier.Profiles[0].ConfigTOML = raw
		if e, n := a.effectiveEasyTier(st); n != nil || e.Mode != "external" {
			t.Fatalf("unnecessary privilege request: %+v", n)
		}
	}
	st.Tailscale.Mode = "system"
	if e, n := a.effectiveEasyTier(st); n == nil || e.Mode != "off" {
		t.Fatal("coexistence bypassed")
	}
	st.EasyTier.Coexist = true
	if e, n := a.effectiveEasyTier(st); n != nil || e.Mode != "external" {
		t.Fatal("valid coexistence blocked")
	}
}

func TestEasyTierExternalProxyBypass(t *testing.T) {
	var want sysproxy.Proxy
	a := &App{setSysProxy: func(p sysproxy.Proxy) error { want = p; return nil }}
	a.et = &easyTierManager{a: a, profile: "p", snapshot: coreapi.EasyTierStatus{Source: "external", BackendState: "Running", IPv4: "10.21.1.2", NativePrefix: "10.21.1.0/24"}}
	st := config.Defaults()
	st.SystemProxy.Enabled, st.SystemProxy.PAC, st.SystemProxy.UseDefaultBypass = true, false, false
	st.EasyTier = config.EasyTier{Mode: "external", Active: "p", MagicDNS: true, Profiles: []config.EasyTierProfile{{ID: "p", ConfigTOML: "hostname = 'lab'"}}}
	if err := a.applySystemProxy(st); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(want.Bypass, sysproxy.NetworkBypass([]string{"10.21.1.0/24"})[0]) || !slices.Contains(want.Bypass, "*.et.net") {
		t.Fatal(want.Bypass)
	}
	st.Tailscale.Mode, st.Tailscale.Coexist, st.EasyTier.Coexist = "system", true, true
	a.ts = &tailscaleManager{a: a, status: coreapi.TailscaleStatus{Source: "system", BackendState: "Running"}}
	if err := a.applySystemProxy(st); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(want.Bypass, "*.et.net") || !slices.Contains(want.Bypass, "*.ts.net") || !slices.Contains(want.Bypass, sysproxy.NetworkBypass([]string{"10.21.1.0/24"})[0]) {
		t.Fatalf("coexistence lost one network: %v", want.Bypass)
	}
	if runtime.GOOS == "windows" {
		if slices.Contains(want.Bypass, enhance.TailnetIPv4) || !slices.Contains(want.Bypass, "100.64.*") {
			t.Fatalf("Windows system proxy bypass should translate Tailscale CIDR: %v", want.Bypass)
		}
	}
}

func TestEasyTierDesktopTunStableAndPeerDomainFakeIP(t *testing.T) {
	cfgTemplate := func(et enhance.EasyTier) (*yamlx.Map, LC.Tun) {
		cfg := yamlx.MapOf(
			"dns", yamlx.MapOf("enable", true, "enhanced-mode", "fake-ip", "fake-ip-filter", []any{"*.lan"}),
			"tun", yamlx.MapOf("enable", true, "auto-route", true, "route-exclude-address", []any{"203.0.113.0/24"}),
			"rules", []any{"MATCH,PROXY"},
		)
		if _, err := enhance.ApplyMesh(cfg, nil, et); err != nil {
			t.Fatal(err)
		}
		data, err := yamlx.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := mihomo.UnmarshalRawConfig(data)
		if err != nil {
			t.Fatal(err)
		}
		return cfg, LC.Tun{Enable: true, RouteExcludeAddress: raw.Tun.RouteExcludeAddress}
	}
	e := config.EasyTier{Mode: "external", Active: "lab", MagicDNS: true, Profiles: []config.EasyTierProfile{{ID: "lab", ConfigTOML: "ipv4 = '10.31.0.2/24'\n[[peer]]\nuri = 'tcp://198.51.100.15:11010'\n[[peer]]\nuri = 'tcp://peer.example.invalid:11010'"}}}
	initMesh := meshInput(e, coreapi.EasyTierStatus{})
	cfg0, tun0 := cfgTemplate(*initMesh)
	if !slices.Contains(cfg0.Slice("rules"), any("DOMAIN,peer.example.invalid,DIRECT")) {
		t.Fatalf("missing peer host DIRECT rule: %v", cfg0.Slice("rules"))
	}
	if !slices.Contains(cfg0.Map("dns").Slice("fake-ip-filter"), any("peer.example.invalid")) {
		t.Fatalf("missing peer host fake-ip-filter: %v", cfg0.Map("dns").Slice("fake-ip-filter"))
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		return
	}
	running := meshInput(e, coreapi.EasyTierStatus{
		Source: "external", BackendState: "Running", IPv4: "10.31.0.2",
		NativePrefix: "10.31.0.0/24", Routes: []string{"192.168.10.0/24"},
		Peers: []coreapi.EasyTierPeer{{IPv4: "10.32.0.5"}},
	})
	_, tun1 := cfgTemplate(*running)
	tun0.Sort()
	tun1.Sort()
	if !tun0.Equal(tun1) {
		t.Fatalf("EasyTier status poll recreated live TUN: %v -> %v", tun0.RouteExcludeAddress, tun1.RouteExcludeAddress)
	}
	if slices.ContainsFunc(tun1.RouteExcludeAddress, func(p netip.Prefix) bool { return p == netip.MustParsePrefix("10.31.0.0/24") }) {
		t.Fatalf("dynamic subnet polluted static TUN exclusions: %v", tun1.RouteExcludeAddress)
	}
}

func TestSequenceQuickChoices(t *testing.T) {
	all := []ProxyItem{{Name: "unverified", Type: "Trojan"}, {Name: "checked", Type: "Vless"}, {Name: "extra", Type: "Trojan"}, {Name: "DIRECT", Type: "Direct"}}
	v := ProxiesView{Global: &ProxyGroup{Name: "GLOBAL", All: all}, Groups: []ProxyGroup{{Name: "other", All: all}}}
	rules := []coreapi.Sequence{{ProfileUID: "local", Group: "GLOBAL", Order: []string{"unverified", "checked", "DIRECT"}, Enabled: true}, {ProfileUID: "other", Group: "other", Enabled: true}}
	v.restrictChoices("local", rules, []coreapi.SequenceStatus{{Group: "GLOBAL", Nodes: []coreapi.SequenceNodeStatus{{Name: "checked", Present: true, Healthy: true}, {Name: "unverified", Present: true}, {Name: "extra", Present: true, Healthy: true}, {Name: "DIRECT", Present: true, Healthy: true}}}})
	if len(v.Global.All) != 1 || v.Global.All[0].Name != "checked" || len(v.Groups[0].All) != 4 || all[0].Name != "unverified" {
		t.Fatal(v)
	}
}

func TestLocalRoutingBackupRoundTrip(t *testing.T) {
	a := &App{}
	a.dirs.Data, a.dirs.Backups, a.dirs.Sync = t.TempDir(), t.TempDir(), t.TempDir()
	var err error
	if a.sealer, err = secure.NewSealer(secure.RandomBytes(32), nil); err != nil {
		t.Fatal(err)
	}
	if a.settings, err = config.LoadWithSealer(filepath.Join(a.dirs.Data, "settings.json"), a.sealer); err != nil {
		t.Fatal(err)
	}
	if a.secrets, err = secure.OpenSecrets(filepath.Join(a.dirs.Data, "secrets.bin"), a.sealer); err != nil {
		t.Fatal(err)
	}
	if a.profiles, err = profiles.Open(t.TempDir(), a.sealer); err != nil {
		t.Fatal(err)
	}
	a.syncer = newSyncer(a)
	_, saved, err := a.settings.Update(func(st *config.Settings) {
		st.EasyTier = config.EasyTier{Mode: "external", Active: "lab", Profiles: []config.EasyTierProfile{{ID: "lab", ConfigTOML: "hostname='backup-marker'"}, {ID: "alt", ConfigTOML: "hostname='alt-marker'"}}}
		st.ProxySequences = []coreapi.Sequence{{Enabled: true, ProfileUID: "profile1", Group: "sequence-marker", Order: []string{"b", "a"}}}
		st.ProxyChains = []config.ProxyChain{{Match: "all", Through: "shared"}, {Match: "chain-marker", Through: "local", Enabled: true, ProfileUID: "profile1", Replace: true}}
	})
	if err != nil {
		t.Fatal(err)
	}
	remote, err := a.remoteSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if remote.Files[pathLocalRouting] != nil || !bytes.Contains(remote.Files[pathSettings], []byte("shared")) {
		t.Fatal("remote snapshot scope")
	}
	for _, raw := range remote.Files {
		if bytes.Contains(raw, []byte("-marker")) {
			t.Fatal("device routing in remote backup")
		}
	}
	name, err := a.createLocalBackup()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(a.dirs.Backups, name))
	if err != nil || bytes.Contains(raw, []byte("backup-marker")) {
		t.Fatal("unsealed local backup", err)
	}
	snap, err := a.readLocalBackup(name)
	if err != nil {
		t.Fatal(err)
	}
	file, err := cloudsync.Export(snap, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	imported, err := cloudsync.Import(file, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	var b backupRouting
	if err = json.Unmarshal(imported.Files[pathLocalRouting], &b); err != nil {
		t.Fatal(err)
	}
	apply := func(b backupRouting) config.Settings {
		patch := map[string]any{}
		b.patch(patch)
		_, st, err := a.settings.Patch(canonical(patch))
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	empty := apply(backupRouting{EasyTier: config.EasyTier{Mode: "off"}})
	if len(empty.EasyTier.Profiles) != 0 || empty.EasyTier.Active != "" || len(empty.ProxySequences) != 0 || len(empty.ProxyChains) != 0 {
		t.Fatal("empty backup retained stale device values")
	}
	got := apply(b)
	if !reflect.DeepEqual(saved.EasyTier, got.EasyTier) || !reflect.DeepEqual(saved.ProxySequences, got.ProxySequences) || !reflect.DeepEqual(saved.ProxyChains, got.ProxyChains) {
		t.Fatal("backup lost profiles, order or replacement consent")
	}
	if err := (appSource{a: a}).Apply(t.Context(), map[string][]byte{pathSettings: []byte(`{"EASYTIER":{"mode":"off"},"proxySequences":null}`), pathLocalRouting: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.settings.Get(), got) {
		t.Fatal("remote settings overwrote local routing")
	}
}
