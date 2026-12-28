package app

import (
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestPeerPublicAddrsFromConfig(t *testing.T) {
	toml := `hostname = "x"
ipv4 = "192.168.192.2/24"

[network_identity]
network_name = "n"
network_secret = "s"

[[peer]]
uri = "tcp://39.98.74.92:51443/"

[[peer]]
uri = "wss://nas.example.com:11443/"
`
	// Offline extraction keeps both the literal IP and the unresolved name.
	got := meshInput(dnsProfile(toml), coreapi.EasyTierStatus{})
	if got == nil || !slices.Equal(got.Routes, []string{"39.98.74.92/32"}) || !slices.Equal(got.PeerHosts, []string{"nas.example.com"}) {
		t.Fatalf("unexpected peer endpoints: %+v", got)
	}
}

func TestPeerPublicAddrsIgnoresNonPeer(t *testing.T) {
	toml := `[network_identity]
network_name = "n"
network_secret = "s"

[flags]
no_tun = false
`
	if got := meshInput(dnsProfile(toml), coreapi.EasyTierStatus{}); got != nil {
		t.Fatalf("unexpected routes: %v", got)
	}
}
