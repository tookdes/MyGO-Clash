package easynet

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	mesh "github.com/metacubex/mihomo/component/easytier"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// SystemObserver belongs to one watcher, not a process-wide network cache.
// Never download, install or start a node to observe a system installation.
type SystemObserver struct {
	selected string
	cli      os.FileInfo
	last     coreapi.EasyTierStatus
	peerID   uint32
	index    int
	expires  time.Time
}

// GUI applications may have a minimal PATH. Only fall back to a previously
// installed, verified release; a loose executable under home is not trusted.
func (o *SystemObserver) installedCLI(home string) string {
	asset, ok := easyTierAssets()
	if !ok || !filepath.IsAbs(home) {
		return ""
	}
	dir := filepath.Join(home, "bin")
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return ""
	}
	path := filepath.Join(dir, asset.cli)
	if o.cli != nil && sameCLI(path, o.cli) {
		return path
	}
	info, err := os.Lstat(path)
	if err != nil || !sameCLI(path, info) {
		return ""
	}
	r, err := asset.verifiedArchive(filepath.Join(dir, asset.archiveName()))
	if err != nil || asset.verifyInstalled(dir, r) != nil || !sameCLI(path, info) {
		return ""
	}
	o.cli = info
	return path
}

func SystemStatus(ctx context.Context, iface string) coreapi.EasyTierStatus {
	return new(SystemObserver).Status(ctx, iface, "")
}

// A successful empty reply is authoritative. Only bridge a complete RPC
// outage with a live node identity and an unchanged OS interface. Never
// extend the deadline with a borrowed result or guess from the subnet alone.
func (o *SystemObserver) remember(st coreapi.EasyTierStatus, peerID uint32, index int, unavailable bool, now time.Time) coreapi.EasyTierStatus {
	old := o.last
	if unavailable && now.Before(o.expires) && peerID != 0 && peerID == o.peerID && index == o.index &&
		st.Interface == old.Interface && st.IPv4 == old.IPv4 && st.NativePrefix == old.NativePrefix && st.Hostname == old.Hostname {
		st.Peers, st.Routes = old.Peers, old.Routes
		st.Error += "; using recent EasyTier peer snapshot"
		return st
	}
	o.last, o.expires = coreapi.EasyTierStatus{}, time.Time{}
	if st.Error == "" && peerID != 0 && len(st.Peers) > 0 {
		o.last, o.peerID, o.index, o.expires = st, peerID, index, now.Add(20*time.Second)
	}
	return st
}

// Status is strictly observational. Do not guess a tunnel from a private
// prefix, a Wintun driver, or a partial match on the device name.
func (o *SystemObserver) Status(ctx context.Context, iface, home string) coreapi.EasyTierStatus {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	st := coreapi.EasyTierStatus{Source: "system", BackendState: "NoState"}
	iface = strings.TrimSpace(iface)
	if o.selected != iface {
		*o = SystemObserver{selected: iface}
	}
	var local cliRow
	var unavailable bool
	path, err := exec.LookPath("easytier-cli")
	if err != nil {
		path = ""
	}
	// Both attempts share the same deadline. A broken PATH installation
	// must not mask the verified CLI. Never mix rows from two clients.
	for attempt := range 2 {
		if ctx.Err() != nil {
			break
		}
		if attempt == 1 {
			fallback := o.installedCLI(home)
			if fallback == path {
				break
			}
			path = fallback
		}
		if path == "" {
			continue
		}
		query := func(command string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, path, "-o", "json", command)
			return queryCLI(cmd, command)
		}
		node, err := query("node")
		if err != nil || json.Unmarshal(node, &local) != nil || local.ip() == "" {
			local = cliRow{}
			st.Error = "easytier-cli node unavailable; peer DNS and learned routes unavailable"
			continue
		}
		st.IPv4, st.Hostname, st.Error = local.ip(), local.Hostname, ""
		peers, routes, peerErr, routeErr := queryPeerRoutes(query)
		unavailable = peerErr != nil && routeErr != nil
		if err := errors.Join(peerErr, routeErr, readPeers(&st, peers, routes)); err != nil {
			st.Error = err.Error()
		}
		break
	}
	if st.IPv4 == "" && st.Error == "" {
		st.Error = "easytier-cli not found in PATH or verified installation; peer DNS and learned routes unavailable"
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
			return o.remember(st, local.PeerID, dev.Index, unavailable, time.Now())
		}
	}
	o.last, o.expires = coreapi.EasyTierStatus{}, time.Time{}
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
