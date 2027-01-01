package easynet

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/pelletier/go-toml/v2"
)

// Inspect only the knobs the host must know about. The original document,
// not a re-encoding of this projection, goes to easytier-core. Never return
// a TOML decoder diagnostic: it may quote a line containing credentials.
type ConfigInfo struct {
	RPCPortal any    `toml:"rpc_portal"`
	Hostname  string `toml:"hostname"`
	IPv4      string `toml:"ipv4"`
	IPv6      string `toml:"ipv6"`
	DHCP      any    `toml:"dhcp"`
	DHCPv6    any    `toml:"dhcpv6"`
	Flags     struct {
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
	// -r supplies the managed endpoint. Do not rely on a particular
	// release's flag/TOML precedence to keep management on loopback.
	if c.RPCPortal != nil {
		addr, ok := c.RPCPortal.(string)
		if _, err := coreapi.EasyTierRPC(addr); !ok || err != nil {
			return ConfigInfo{}, errors.New("EasyTier config.toml: rpc_portal must be a loopback endpoint")
		}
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

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// Observations from the CLI are not authority to bypass the proxy for
// public destinations. Explicit transport endpoints are handled separately.
func IsOverlayIPv4(ip netip.Addr) bool {
	return ip.Is4() && (ip.IsPrivate() || carrierNAT.Contains(ip))
}

func MeshRoute(raw string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	// /16 is the widest learned subnet; every allowed address pool is
	// /16 or wider, so a permitted prefix cannot cross a pool boundary.
	if err != nil || p.Bits() < 16 || !IsOverlayIPv4(p.Addr()) {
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
