package easynet

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// Inspect only the knobs the host must know about. The original document,
// not a re-encoding of this projection, goes to easytier-core. Never return
// a TOML decoder diagnostic: it may quote a line containing credentials.
type ConfigInfo struct {
	Hostname string `toml:"hostname"`
	IPv4     string `toml:"ipv4"`
	IPv6     string `toml:"ipv6"`
	DHCP     any    `toml:"dhcp"`
	DHCPv6   any    `toml:"dhcpv6"`
	Flags    struct {
		NoTUN bool `toml:"no_tun"`
	} `toml:"flags"`
	Peer  []peerConfig `toml:"peer"`
	Peers []peerConfig `toml:"peers"`
}

type peerConfig struct {
	URI string `toml:"uri"`
}

func InspectConfig(raw string) (ConfigInfo, error) {
	var c ConfigInfo
	if err := toml.Unmarshal([]byte(raw), &c); err != nil {
		return ConfigInfo{}, errors.New("invalid EasyTier config.toml")
	}
	return c, nil
}

func addressAssignment(v any) bool {
	switch v {
	case nil, false, "", "false":
		return false
	}
	return true // true or a CIDR
}

func (c ConfigInfo) wantsIPv4() bool {
	return c.IPv4 != "" || addressAssignment(c.DHCP)
}

func (c ConfigInfo) NeedsTUN() bool {
	// With no virtual address the official core just forwards packets.
	return !c.Flags.NoTUN && (c.wantsIPv4() || c.IPv6 != "" || addressAssignment(c.DHCPv6))
}

// IsOverlayIPv4 permits private and CGNAT addresses (both are unicast),
// matching the invariant enforced by enhance.meshSet on masked prefixes.
func IsOverlayIPv4(ip netip.Addr) bool { return ip.Is4() && ip.IsGlobalUnicast() }

func MeshRoute(raw string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil || p.Bits() == 0 || !IsOverlayIPv4(p.Addr()) || !IsOverlayIPv4(p.Masked().Addr()) {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

func nativeSubnet(raw, ip string) string {
	p, ok := MeshRoute(raw)
	addr, err := netip.ParseAddr(ip)
	if !ok || err != nil || p.Bits() == 32 || !p.Contains(addr) {
		return ""
	}
	return p.String()
}
