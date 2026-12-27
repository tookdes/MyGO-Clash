package easynet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
		query := func(command string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, path, "-o", "json", command)
			hideCLI(cmd)
			cmd.WaitDelay = time.Second
			data, err := cmd.Output()
			if err != nil {
				return nil, fmt.Errorf("easytier-cli %s: %w", command, err)
			}
			return data, nil
		}
		node, err := query("node")
		if err == nil && json.Unmarshal(node, &local) == nil && local.ip() != "" {
			st.IPv4, st.Hostname = local.ip(), local.Hostname
			peers, routes, peerErr, routeErr := queryPeerRoutes(query)
			if err := errors.Join(peerErr, routeErr, readPeers(&st, peers, routes)); err != nil {
				st.Error = err.Error()
			}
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
