package app

import (
	"slices"
	"testing"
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
	// Only the literal IP is deterministic; the hostname is resolved over
	// public DNS, which the test must not depend on. Assert the IP shows up.
	got := resolvePeerAddrs(toml)
	if !slices.Contains(got, "39.98.74.92/32") {
		t.Fatalf("peer IP not excluded: %v", got)
	}
}

func TestPeerPublicAddrsIgnoresNonPeer(t *testing.T) {
	toml := `[network_identity]
network_name = "n"
network_secret = "s"

[flags]
no_tun = false
`
	if got := resolvePeerAddrs(toml); len(got) != 0 {
		t.Fatalf("unexpected routes: %v", got)
	}
}
