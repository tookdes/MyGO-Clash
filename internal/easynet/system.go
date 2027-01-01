package easynet

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os/exec"
	"slices"
	"strings"
	"time"

	mesh "github.com/metacubex/mihomo/component/easytier"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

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
			return queryCLI(cmd, command)
		}
		node, err := query("node")
		if err == nil && json.Unmarshal(node, &local) == nil && local.ip() != "" {
			st.IPv4, st.Hostname = local.ip(), local.Hostname
			peers, routes, peerErr, routeErr := queryPeerRoutes(query)
			if err := errors.Join(peerErr, routeErr, readPeers(&st, peers, routes)); err != nil {
				st.Error = err.Error()
			}
		} else {
			st.Error = "easytier-cli node unavailable; peer DNS and learned routes unavailable"
		}
	} else {
		st.Error = "easytier-cli not found in PATH; peer DNS and learned routes unavailable"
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
			st.NativePrefix = nativeSubnet(addr.String(), st.IPv4)
			if st.NativePrefix == "" && local.ip() == st.IPv4 {
				st.NativePrefix = local.subnet()
			}
			return st
		}
	}
	if st.Error != "" {
		st.Error += "; "
	}
	st.Error += "no active interface matches EasyTier; check easytier-cli or specify the exact interface name"
	st.Peers, st.Routes = nil, nil
	return st
}

// validRoutes keeps only the valid IPv4 CIDRs, sorted and deduplicated.
func validRoutes(routes []string) []string {
	var out []string
	for _, raw := range routes {
		if p, ok := MeshRoute(raw); ok {
			out = append(out, p.String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
