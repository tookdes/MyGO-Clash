package easynet

import (
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// TestParseCLIStatus uses the real 2.7.2 easytier-cli JSON shapes.
func TestParseCLIStatus(t *testing.T) {
	nodeData := []byte(`{"peer_id":3955193355,"ipv4_addr":"10.126.126.2/24","hostname":"testnode"}`)
	peerData := []byte(`[
	  {"cidr":"10.126.126.2/24","ipv4":"10.126.126.2","hostname":"testnode","cost":"Local","lat_ms":"-"},
	  {"cidr":"10.126.126.3/32","ipv4":"10.126.126.3","hostname":"peer-a","cost":"p2p","lat_ms":"18.00","rx_bytes":"1.50 MB","tx_bytes":"768 B","tunnel_proto":"tcp,udp"},
	  {"cidr":"10.126.126.4/32","ipv4":"10.126.126.4","hostname":"peer-b","cost":"relay(2)","lat_ms":"42.00","tunnel_proto":"wss"},
	  {"cidr":"10.126.126.5/32","ipv4":"10.126.126.5","hostname":"peer-c","cost":"relay(2)","lat_ms":"30.00","tunnel_proto":"tcp,wss"}
	]`)
	routeData := []byte(`[
	  {"ipv4":"10.126.126.2/24","hostname":"testnode","proxy_cidrs":"","path_latency":0},
	  {"ipv4":"10.126.126.3/32","hostname":"peer-a","proxy_cidrs":"192.168.9.0/24","path_latency":12.5},
	  {"ipv4":"10.126.126.4/32","hostname":"peer-b","proxy_cidrs":"10.0.0.0/24, 10.1.0.0/24","path_latency":7.0}
	]`)
	st, err := parseCLIStatus(nodeData, peerData, routeData)
	if err != nil {
		t.Fatal(err)
	}
	if st.Source != "external" || st.BackendState != "Running" || st.Hostname != "testnode" || st.IPv4 != "10.126.126.2" {
		t.Fatalf("node: %+v", st)
	}
	if len(st.Peers) != 3 {
		t.Fatalf("peers: %+v", st.Peers)
	}
	byName := map[string]coreapi.EasyTierPeer{}
	for _, p := range st.Peers {
		byName[p.Hostname] = p
	}
	a := byName["peer-a"]
	if a.IPv4 != "10.126.126.3" || !a.Direct || a.LatencyMS != 12 || a.RxBytes != 1500000 || a.TxBytes != 768 || !slices.Equal(a.Routes, []string{"192.168.9.0/24"}) {
		t.Fatalf("peer-a: %+v", a)
	}
	b := byName["peer-b"]
	if b.Direct || !slices.Equal(b.Routes, []string{"10.0.0.0/24", "10.1.0.0/24"}) {
		t.Fatalf("peer-b: %+v", b)
	}
	// A relay route cost with a live tcp tunnel is still a direct peer.
	c := byName["peer-c"]
	if !c.Direct {
		t.Fatalf("peer-c should be direct via tcp tunnel: %+v", c)
	}
	if !slices.Equal(st.Routes, []string{"10.0.0.0/24", "10.1.0.0/24", "192.168.9.0/24"}) {
		t.Fatalf("routes: %v", st.Routes)
	}
}

func TestHasDirectTunnel(t *testing.T) {
	for proto, want := range map[string]bool{
		"tcp":        true,
		"udp6":       true,
		"txt-tcp6":   true,
		"quic":       true,
		"wg":         true,
		"tcp,wss":    true,
		"wss":        false,
		"ws":         false,
		"faketcp":    false,
		"":           false,
		"-":          false,
	} {
		if got := hasDirectTunnel(proto); got != want {
			t.Fatalf("hasDirectTunnel(%q) = %v, want %v", proto, got, want)
		}
	}
}

func TestParseHumanSize(t *testing.T) {
	for in, want := range map[string]uint64{
		"768 B":  768,
		"1.50 MB": 1500000,
		"3.2 KB":  3200,
		"2 GB":    2000000000,
		"-":       0,
		"":        0,
	} {
		if got := parseHumanSize(in); got != want {
			t.Fatalf("parseHumanSize(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestParseCLIStatusNoPeers(t *testing.T) {
	st, err := parseCLIStatus(
		[]byte(`{"peer_id":1,"ipv4_addr":"10.126.126.2/24","hostname":"alone"}`),
		[]byte(`[{"ipv4":"10.126.126.2","hostname":"alone","cost":"Local"}]`),
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Peers) != 0 || st.BackendState != "Running" {
		t.Fatalf("expected no remote peers: %+v", st)
	}
}

func TestParseOverlayAddr(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.192.2/24": "192.168.192.2",
		"10.126.126.3":     "10.126.126.3",
	} {
		if got, err := parseOverlayAddr(in); err != nil || got != want {
			t.Fatalf("%q: got %q, %v", in, got, err)
		}
	}
	if _, err := parseOverlayAddr(""); err == nil {
		t.Fatal("empty accepted")
	}
	if _, err := parseOverlayAddr("not-an-ip"); err == nil {
		t.Fatal("garbage accepted")
	}
}
