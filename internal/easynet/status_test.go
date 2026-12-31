package easynet

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestQueryRouteDoesNotWaitForPeerTimeout(t *testing.T) {
	ready := make(chan struct{})
	peers, routes, peerErr, routeErr := queryPeerRoutes(func(command string) ([]byte, error) {
		if command == "route" {
			close(ready)
			return []byte(`[]`), nil
		}
		select {
		case <-ready:
			return []byte(`[{`), context.DeadlineExceeded
		case <-time.After(5 * time.Second):
			return nil, context.Canceled
		}
	})
	if peers != nil || peerErr != context.DeadlineExceeded || string(routes) != "[]" || routeErr != nil {
		t.Fatalf("peer timeout interfered with routes: %s %v, %s %v", peers, peerErr, routes, routeErr)
	}
}

func TestCLIPeerAndRouteFallback(t *testing.T) {
	node := []byte(`{"ipv4_addr":"10.235.191.1/24","hostname":"scan-0"}`)
	peer := []byte(`[{"ipv4":"10.235.191.3","hostname":"scan-2","cost":"p2p","lat_ms":"0.24","tunnel_proto":"tcp","id":"3719294238","rx_bytes":"2.67 kB"}]`)
	route := []byte(`[
		{"ipv4":"10.235.191.1/24","next_hop_ipv4":"-","path_len":0},
		{"ipv4":"10.235.191.3/24","next_hop_ipv4":"DIRECT","next_hop_lat":0.245,"path_len":1,"path_latency":500,"proxy_cidrs":"192.168.2.0/24,192.168.100.0/24"},
		{"ipv4":"10.235.191.4/24","path_len":2,"path_latency":42},
		{"ipv4":"10.235.191.5/24","hostname":"incomplete"}
	]`)
	for _, data := range [][]byte{peer, nil, []byte(`{`)} {
		st, err := parseCLIStatus(node, data, route)
		if err != nil || len(st.Peers) != 3 {
			t.Fatalf("status: %+v, %v", st, err)
		}
		p := st.Peers[0]
		if !p.Direct || p.LinkUnknown || !p.LatencySubMS || p.LatencyMS != 0 || !slices.Equal(st.Routes, []string{"192.168.100.0/24", "192.168.2.0/24"}) {
			t.Fatalf("lost direct route or overrode the RTT: %+v", st)
		}
		if len(data) > 1 && (p.ID != 3719294238 || p.RxBytes != 2670) {
			t.Fatalf("lost CLI peer fields: %+v", p)
		}
		if st.Peers[1].Direct || st.Peers[1].LinkUnknown || st.Peers[1].LatencyMS != 42 || !st.Peers[2].LinkUnknown {
			t.Fatalf("relay and unknown must be distinct: %+v", st.Peers)
		}
	}
}

func TestSystemPeerFormats(t *testing.T) {
	var st coreapi.EasyTierStatus
	st.IPv4 = "10.0.0.1"
	err := readPeers(&st,
		[]byte(`{"peers":[{"ipv4":"10.0.0.2/24","cost":1,"peer_id":12,"path_latency":18}]}`),
		[]byte(`{"routes":[{"route":{"ipv4_addr":"10.0.0.2/24","proxy_cidrs":["10.22.0.0/16","0.0.0.0/0"]}}]}`))
	if err != nil || len(st.Peers) != 1 || st.Peers[0].ID != 12 || !st.Peers[0].Direct || !slices.Equal(st.Routes, []string{"10.22.0.0/16"}) {
		t.Fatalf("legacy system status: %+v, %v", st, err)
	}
}
