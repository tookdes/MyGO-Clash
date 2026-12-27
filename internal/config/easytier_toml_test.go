package config

import (
	"slices"
	"strings"
	"testing"
)

func TestParseEasyTierTOMLManual(t *testing.T) {
	toml := `# imported from the EasyTier GUI
instance_name = "home"
hostname = "mac-mini"
dhcp = true

[network_identity]
network_name = "my-net"
network_secret = "s3cret"

[[peer]]
uri = "tcp://public.easytier.top:11010"

[[peer]]
uri = "udp://192.0.2.10:11010"

[[proxy_network]]
cidr = "10.144.8.0/24"

[[exit_node]]
cidr = "0.0.0.0/0"

[flags]
latency_first = true
enable_kcp_proxy = true
enable_quic_proxy = false
enable_encryption = true
private_mode = true
mtu = 1380
tld_dns_zone = "overlay.example."
`
	got, err := ParseEasyTierTOML([]byte(toml))
	if err != nil {
		t.Fatal(err)
	}
	p := got.Profile
	if p.Web || p.NetworkName != "my-net" || got.Secret != "s3cret" {
		t.Fatalf("identity: %+v secret %q", p, got.Secret)
	}
	if p.Name != "home" || p.Hostname != "mac-mini" || !p.DHCP || p.IPv4 != "" {
		t.Fatalf("top level: %+v", p)
	}
	if !slices.Equal(p.Peers, []string{"tcp://public.easytier.top:11010", "udp://192.0.2.10:11010"}) {
		t.Fatalf("peers: %v", p.Peers)
	}
	if !slices.Equal(p.ProxyNetworks, []string{"10.144.8.0/24"}) || !slices.Equal(p.ExitNodes, []string{"0.0.0.0/0"}) {
		t.Fatalf("routes: %v %v", p.ProxyNetworks, p.ExitNodes)
	}
	if !p.LatencyFirst || !p.EnableKCP || p.EnableQUIC || p.TLDDNSZone != "overlay.example" {
		t.Fatalf("flags: %+v", p)
	}
	if p.Encryption == nil || !*p.Encryption || p.PrivateMode == nil || !*p.PrivateMode || p.MTU != 1380 {
		t.Fatalf("encryption/private/mtu: %+v", p)
	}
}

func TestParseEasyTierTOMLStaticIPv4(t *testing.T) {
	toml := `ipv4 = "10.144.8.2/24"
hostname = "node"

[network_identity]
network_name = "n"
network_secret = "k"
`
	got, err := ParseEasyTierTOML([]byte(toml))
	if err != nil {
		t.Fatal(err)
	}
	if got.Profile.DHCP || got.Profile.IPv4 != "10.144.8.2/24" {
		t.Fatalf("static ipv4: %+v", got.Profile)
	}
}

func TestParseEasyTierTOMLWebConfig(t *testing.T) {
	toml := `[config_server]
url = "tcp://public.easytier.top:11010"
auth_token = "abc123"
`
	got, err := ParseEasyTierTOML([]byte(toml))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Profile.Web || got.Profile.NetworkName != "" || got.Secret != "tcp://public.easytier.top:11010/abc123" {
		t.Fatalf("web: %+v secret %q", got.Profile, got.Secret)
	}
}

func TestParseEasyTierTOMLWebShorthand(t *testing.T) {
	got, err := ParseEasyTierTOML([]byte("[config_server]\nauth_token = \"tok\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Profile.Web || got.Secret != "tok" {
		t.Fatalf("shorthand: %+v secret %q", got.Profile, got.Secret)
	}
}

func TestParseEasyTierTOMLExtraAndQuotedKeys(t *testing.T) {
	toml := `"hostname" = "node-a"
instance_id = "11111111-2222-4333-8444-555555555555"   # stripped by the host
unknown_flag = 42

[network_identity]
network_name = "n"
network_secret = "k"

[flags]
no_tun = true # ignored by the importer
bind_device = false

[some_other_section]
whatever = "ignored"
`
	got, err := ParseEasyTierTOML([]byte(toml))
	if err != nil {
		t.Fatal(err)
	}
	if got.Profile.Hostname != "node-a" || got.Profile.NetworkName != "n" || got.Secret != "k" {
		t.Fatalf("parsed: %+v secret %q", got.Profile, got.Secret)
	}
	if len(got.Profile.Peers) != 0 {
		t.Fatalf("stray peers: %v", got.Profile.Peers)
	}
}

func TestParseEasyTierTOMLEmpty(t *testing.T) {
	if _, err := ParseEasyTierTOML([]byte("# nothing here\n[flags]\nno_tun = true\n")); err == nil || !strings.Contains(err.Error(), "network_name") {
		t.Fatalf("expected missing network error, got %v", err)
	}
}

func TestParseEasyTierTOMLExitNodesArray(t *testing.T) {
	toml := `exit_nodes = ["10.0.0.1", "10.0.0.2"]

[network_identity]
network_name = "n"
network_secret = "k"
`
	got, err := ParseEasyTierTOML([]byte(toml))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Profile.ExitNodes, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Fatalf("exit nodes: %v", got.Profile.ExitNodes)
	}
}
