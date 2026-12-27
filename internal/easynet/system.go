package easynet

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	mesh "github.com/metacubex/mihomo/component/easytier"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// IsOverlayIPv4 reports whether addr is a usable EasyTier overlay address.
// Overlay addresses are private (RFC1918, e.g. 10.x or 192.168.x) or CGNAT,
// never public unicast, so netip's IsGlobalUnicast must not gate them.
func IsOverlayIPv4(addr netip.Addr) bool {
	return addr.Is4() && !addr.IsUnspecified() && !addr.IsLoopback() && !addr.IsMulticast()
}

// SystemStatus is strictly observational. Do not guess a tunnel from a
// private prefix, a Wintun driver, or a partial match on the device name.
func SystemStatus(ctx context.Context, iface string) coreapi.EasyTierStatus {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	st := coreapi.EasyTierStatus{Source: "system", BackendState: "NoState"}
	iface = strings.TrimSpace(iface)
	var local cliRow
	if path, err := exec.LookPath("easytier-cli"); err == nil {
		query := func(command string) []byte {
			cmd := exec.CommandContext(ctx, path, "-o", "json", command)
			hideCLI(cmd)
			data, err := cmd.Output()
			if err != nil {
				return nil
			}
			return data
		}
		_ = json.Unmarshal(query("node"), &local)
		if local.ip() != "" {
			st.IPv4, st.Hostname = local.ip(), local.Hostname
			readPeers(&st, query("peer"), query("route"))
		}
	}
	devices, _ := net.Interfaces()
	for _, dev := range devices {
		if dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagLoopback != 0 || iface != "" && dev.Name != iface {
			continue
		}
		addrs, err := dev.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip, err := mesh.ParseNodeIPv4(addr.String())
			if err != nil || !IsOverlayIPv4(ip) {
				continue
			}
			if st.IPv4 == "" && iface == "" || st.IPv4 != "" && st.IPv4 != ip.String() {
				continue
			}
			st.IPv4, st.Interface, st.BackendState = ip.String(), dev.Name, "Running"
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil && prefix.Bits() >= 16 && prefix.Bits() < 32 && ip.IsPrivate() {
				st.Routes = validRoutes(append(st.Routes, prefix.Masked().String()))
			}
			return st
		}
	}
	st.Error = "no active interface matches EasyTier; check easytier-cli or specify the exact interface name"
	st.Peers, st.Routes = nil, nil
	return st
}

type cliRow struct {
	ID         uint32   `json:"peer_id"`
	Hostname   string   `json:"hostname"`
	Address    string   `json:"ipv4_addr"`
	IPv4       string   `json:"ipv4"`
	ProxyCIDRs []string `json:"proxy_cidrs"`
	Cost       int      `json:"cost"`
	Latency    int      `json:"path_latency"`
	Route      *cliRow  `json:"route"`
}

func (r cliRow) ip() string {
	for _, value := range []string{r.Address, r.IPv4} {
		if ip, err := mesh.ParseNodeIPv4(value); err == nil && IsOverlayIPv4(ip) {
			return ip.String()
		}
	}
	return ""
}

func readPeers(st *coreapi.EasyTierStatus, data ...[]byte) {
	seen := map[netip.Addr]int{}
	for _, b := range data {
		var rows []cliRow
		if json.Unmarshal(b, &rows) != nil {
			var wrapped struct {
				Routes []cliRow `json:"routes"`
				Peers  []cliRow `json:"peers"`
			}
			if json.Unmarshal(b, &wrapped) != nil {
				continue
			}
			rows = append(wrapped.Routes, wrapped.Peers...)
		}
		for _, row := range rows {
			if row.Route != nil {
				row = *row.Route
			}
			ip, err := netip.ParseAddr(row.ip())
			if err != nil || ip.String() == st.IPv4 {
				continue
			}
			idx, exists := seen[ip]
			if !exists {
				idx = len(st.Peers)
				seen[ip] = idx
				st.Peers = append(st.Peers, coreapi.EasyTierPeer{ID: row.ID, Hostname: row.Hostname, IPv4: ip.String(), Direct: row.Cost == 1, LatencyMS: row.Latency})
			}
			p := &st.Peers[idx]
			p.Routes = validRoutes(append(p.Routes, row.ProxyCIDRs...))
			st.Routes = append(st.Routes, p.Routes...)
		}
	}
	st.Routes = validRoutes(st.Routes)
}

// validRoutes keeps only the valid IPv4 CIDRs, sorted and deduplicated.
func validRoutes(routes []string) []string {
	var out []string
	for _, raw := range routes {
		if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is4() && p.Bits() > 0 {
			out = append(out, p.Masked().String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
