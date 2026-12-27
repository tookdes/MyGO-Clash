package easynet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// Query independently, within the caller's deadline. A stalled peer query
// must not use up the route fallback's entire time budget (or vice versa).
func queryPeerRoutes(query func(string) ([]byte, error)) (peers, routes []byte, peerErr, routeErr error) {
	var wg sync.WaitGroup
	wg.Go(func() { peers, peerErr = query("peer") })
	wg.Go(func() { routes, routeErr = query("route") })
	wg.Wait()
	if peerErr != nil {
		peers = nil
	}
	if routeErr != nil {
		routes = nil
	}
	return
}

// The 2.7 CLI emits display strings (including cost and proxy_cidrs).
// System installations can also return numeric costs and wrapped RPC rows.
type cliRow struct {
	ID          json.RawMessage `json:"id"`
	PeerID      uint32          `json:"peer_id"`
	Hostname    string          `json:"hostname"`
	Address     string          `json:"ipv4_addr"`
	IPv4        string          `json:"ipv4"`
	Cost        json.RawMessage `json:"cost"`
	ProxyCIDRs  json.RawMessage `json:"proxy_cidrs"`
	LatMS       json.RawMessage `json:"lat_ms"`
	RxBytes     string          `json:"rx_bytes"`
	TxBytes     string          `json:"tx_bytes"`
	TunnelProto string          `json:"tunnel_proto"`
	NextHop     string          `json:"next_hop_ipv4"`
	NextHopLat  float64         `json:"next_hop_lat"`
	PathLen     int             `json:"path_len"`
	PathLatency float64         `json:"path_latency"`
	Route       *cliRow         `json:"route"`
}

func parseOverlayAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			return "", err
		}
		s = prefix.Addr().String()
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || !IsOverlayIPv4(ip) {
		return "", errors.New("not an overlay IPv4 address")
	}
	return ip.String(), nil
}

func (r *cliRow) ip() string {
	for _, value := range []string{r.Address, r.IPv4} {
		if ip, err := parseOverlayAddr(value); err == nil {
			return ip
		}
	}
	return ""
}

func (r *cliRow) subnet() string {
	ip := r.ip()
	if prefix := nativeSubnet(r.Address, ip); prefix != "" {
		return prefix
	}
	return nativeSubnet(r.IPv4, ip)
}

func cliText(raw json.RawMessage) string {
	if len(raw) > 0 && raw[0] == '"' {
		var s string
		_ = json.Unmarshal(raw, &s)
		return strings.TrimSpace(s)
	}
	return string(raw)
}

func (r *cliRow) routes() []string {
	var cidrs []string
	if len(r.ProxyCIDRs) > 0 && r.ProxyCIDRs[0] == '[' {
		_ = json.Unmarshal(r.ProxyCIDRs, &cidrs)
	} else {
		cidrs = strings.Split(cliText(r.ProxyCIDRs), ",")
	}
	for i := range cidrs {
		cidrs[i] = strings.TrimSpace(cidrs[i])
	}
	return cidrs
}

func (r *cliRow) link() (direct, known bool) {
	cost := strings.ToLower(cliText(r.Cost))
	if cost == "p2p" || cost == "1" || hasDirectTunnel(r.TunnelProto) {
		return true, true
	}
	if n, err := strconv.Atoi(cost); (err == nil && n > 1) || cost == "relay" || strings.HasPrefix(cost, "relay(") {
		return false, true
	}
	if r.PathLen == 1 || strings.EqualFold(r.NextHop, "DIRECT") {
		return true, true
	}
	return false, r.PathLen > 1
}

func hasDirectTunnel(protos string) bool {
	for _, p := range strings.Split(protos, ",") {
		p = strings.TrimPrefix(strings.TrimSpace(p), "txt-")
		switch strings.TrimSuffix(p, "6") {
		case "tcp", "udp", "wg", "quic":
			return true
		}
	}
	return false
}

func parseCLIStatus(nodeData, peerData, routeData []byte) (coreapi.EasyTierStatus, error) {
	var node cliRow
	if err := json.Unmarshal(nodeData, &node); err != nil {
		return coreapi.EasyTierStatus{}, fmt.Errorf("easytier-cli node: %w", err)
	}
	st := coreapi.EasyTierStatus{Source: "external", BackendState: "Running", Hostname: node.Hostname, IPv4: node.ip(), NativePrefix: node.subnet()}
	if st.IPv4 == "" {
		st.BackendState = "Waiting"
		st.Error = "EasyTier core has no virtual IPv4 yet"
	}
	if err := readPeers(&st, peerData, routeData); err != nil && st.Error == "" {
		st.Error = err.Error()
	}
	return st, nil
}

func cliRows(data []byte) ([]cliRow, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, nil
	}
	if data[0] == '{' {
		var wrapped struct {
			Peers  []cliRow `json:"peers"`
			Routes []cliRow `json:"routes"`
		}
		if err := json.Unmarshal(data, &wrapped); err != nil {
			return nil, err
		}
		return append(wrapped.Peers, wrapped.Routes...), nil
	}
	var rows []cliRow
	err := json.Unmarshal(data, &rows)
	return rows, err
}

// readPeers is shared by managed and system clients. Merge by overlay IP;
// route-only entries must not become relays just because Direct defaults false.
func readPeers(st *coreapi.EasyTierStatus, peerData, routeData []byte) error {
	seen := make(map[string]int)
	var errs []error
	for source, data := range [][]byte{peerData, routeData} {
		rows, err := cliRows(data)
		if err != nil {
			errs = append(errs, fmt.Errorf("easytier-cli %s: %w", []string{"peer", "route"}[source], err))
		}
		for _, row := range rows {
			if row.Route != nil {
				row = *row.Route
			}
			ip := row.ip()
			if ip == "" || ip == st.IPv4 || strings.EqualFold(cliText(row.Cost), "Local") || row.NextHop == "-" && row.PathLen == 0 {
				continue
			}
			idx, ok := seen[ip]
			if !ok {
				idx = len(st.Peers)
				seen[ip] = idx
				st.Peers = append(st.Peers, coreapi.EasyTierPeer{IPv4: ip, LinkUnknown: true})
			}
			p := &st.Peers[idx]
			if p.ID == 0 {
				p.ID = row.PeerID
				if id, err := strconv.ParseUint(cliText(row.ID), 10, 32); err == nil {
					p.ID = uint32(id)
				}
			}
			if p.Hostname == "" {
				p.Hostname = row.Hostname
			}
			if direct, known := row.link(); known && p.LinkUnknown {
				p.Direct, p.LinkUnknown = direct, false
			}
			if row.RxBytes != "" {
				p.RxBytes = parseHumanSize(row.RxBytes)
			}
			if row.TxBytes != "" {
				p.TxBytes = parseHumanSize(row.TxBytes)
			}
			// A path metric can be 500 even on loopback. Prefer measured
			// peer latency; next_hop_lat is only end-to-end on direct links.
			if p.LatencyMS == 0 && !p.LatencySubMS {
				ms, err := strconv.ParseFloat(cliText(row.LatMS), 64)
				if err != nil || ms < 0 || math.IsInf(ms, 0) || math.IsNaN(ms) {
					if p.Direct && row.NextHopLat > 0 {
						ms = row.NextHopLat
					} else {
						ms = row.PathLatency
					}
					if ms <= 0 {
						ms = -1
					}
				}
				if ms >= 1 {
					p.LatencyMS = int(math.Round(ms))
				} else if ms >= 0 {
					p.LatencySubMS = true
				}
			}
			p.Routes = validRoutes(append(p.Routes, row.routes()...))
		}
	}
	for _, p := range st.Peers {
		st.Routes = append(st.Routes, p.Routes...)
	}
	st.Routes = validRoutes(st.Routes)
	return errors.Join(errs...)
}

// parseHumanSize decodes humansize DECIMAL strings (e.g. "2.67 kB").
func parseHumanSize(s string) uint64 {
	s = strings.TrimSpace(s)
	i := 0
	for i < len(s) && (s[i] == '.' || s[i] >= '0' && s[i] <= '9') {
		i++
	}
	val, err := strconv.ParseFloat(s[:i], 64)
	if err != nil {
		return 0
	}
	switch strings.ToUpper(strings.TrimSpace(s[i:])) {
	case "KB":
		val *= 1e3
	case "MB":
		val *= 1e6
	case "GB":
		val *= 1e9
	case "TB":
		val *= 1e12
	case "PB":
		val *= 1e15
	case "B", "":
	default:
		return 0
	}
	return uint64(math.Round(val))
}
