package app

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestEasyTierLearnedBudget(t *testing.T) {
	e := dnsProfile(`peer=[{uri='tcp://203.0.113.17:11010'}]`)
	e.MagicDNS = true
	st := coreapi.EasyTierStatus{Source: "external", BackendState: "Running", NativePrefix: "192.168.9.0/24", IPv4: "192.168.9.2", Hostname: "self"}
	for i := 0; i < 256; i += 2 {
		st.Routes = append(st.Routes, fmt.Sprintf("10.%d.0.0/16", i))
	}
	st.Routes = append(st.Routes, "172.17.0.0/24")
	first := meshInput(e, st)
	slices.Reverse(st.Routes)
	second := meshInput(e, st)
	if !slices.Equal(first.Routes, second.Routes) || !slices.Equal(first.Routes, []string{"172.17.0.0/24", "192.168.9.0/24", "203.0.113.17/32"}) {
		t.Fatalf("sparse /16s or unstable budget: %v", first.Routes)
	}
	for i := 0; i < maxLearnedRoutes+20; i++ {
		st.Peers = append(st.Peers, coreapi.EasyTierPeer{IPv4: fmt.Sprintf("172.18.%d.%d", i/256, i%256)})
	}
	got := meshInput(e, st)
	if len(got.Routes) != maxLearnedRoutes+2 || got.MagicHosts["self.et.net"].String() != st.IPv4 || !slices.Contains(got.Routes, st.NativePrefix) || !slices.Equal(got.TunExclusions, []string{"203.0.113.17/32"}) {
		t.Fatal("rule budget lost native, explicit endpoint, or MagicDNS records")
	}
}

func TestEasyTierPrivateBootstrapNames(t *testing.T) {
	e := dnsProfile(`peer=[{uri='tcp://router:1'},{uri='tcp://nas.LAN.:2'},{uri='tcp://lab.internal:3'},{uri='udp://dev.local:4'},{uri='tcp://host.home.arpa:5'},{uri='tcp://peer.mesh.example.com:6'},{uri='tcp://node.example.com:7'}]`)
	var calls atomic.Int32
	dns := &peerDNSCache{entries: map[string]peerAnswer{"peer.mesh.example.com": {routes: []string{"192.0.2.3/32"}, expires: time.Now().Add(time.Hour)}}}
	dns.lookup = func(ctx context.Context, name string) []netip.Addr {
		calls.Add(1)
		if name != "node.example.com" {
			t.Error("private bootstrap query:", name)
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	}
	got := meshWithDNS(e, coreapi.EasyTierStatus{}, dns, t.Context(), "mesh.example.com")
	if len(got.PeerHosts) != 7 || calls.Load() != 1 || !slices.Equal(got.Routes, []string{"192.0.2.1/32"}) {
		t.Fatalf("private endpoints lost or stale DNS reused: %+v", got)
	}
}
