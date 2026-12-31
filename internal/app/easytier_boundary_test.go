package app

import (
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestEasyTierEndpointNotAdvertisement(t *testing.T) {
	e := dnsProfile(`peer=[{uri='tcp://8.8.8.8:11010'},{uri='udp://node.example:11010'},{uri='udp://bad,REJECT:11010'}]`)
	st := coreapi.EasyTierStatus{Source: "external", BackendState: "Running", IPv4: "1.2.3.4", NativePrefix: "1.2.3.0/24", Routes: []string{"1.2.3.0/24", "10.0.0.0/8", "10.2.0.0/16", "10.3.0.0/16", "192.168.1.0/24"}, Peers: []coreapi.EasyTierPeer{{IPv4: "1.1.1.1"}, {IPv4: "100.64.2.3"}}}
	got := meshInput(e, st)
	if got == nil || got.NativePrefix != "" || !slices.Equal(got.Routes, []string{"100.64.2.3/32", "192.168.1.0/24", "8.8.8.8/32"}) || !slices.Equal(got.TunExclusions, []string{"8.8.8.8/32"}) || !slices.Equal(got.PeerHosts, []string{"node.example"}) {
		t.Fatalf("unexpected mesh: %+v", got)
	}
}
