package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// EasyTier profiles are device-local. The two kinds of credentials are
// separate entries in the sealed store, never properties of this object.
type EasyTier struct {
	Mode      string            `json:"mode"`
	Active    string            `json:"active,omitempty"`
	Interface string            `json:"interface,omitempty"`
	Priority  string            `json:"priority"`
	Coexist   bool              `json:"coexist"`
	MagicDNS  bool              `json:"magicDNS"`
	Profiles  []EasyTierProfile `json:"profiles,omitempty"`
}

type EasyTierProfile struct {
	ID            string                    `json:"id"`
	Name          string                    `json:"name"`
	ProxyName     string                    `json:"proxyName"`
	Hostname      string                    `json:"hostname,omitempty"`
	NetworkName   string                    `json:"networkName,omitempty"`
	IPv4          string                    `json:"ipv4,omitempty"`
	ControlVia    string                    `json:"controlVia,omitempty"`
	TLDDNSZone    string                    `json:"tldDNSZone,omitempty"`
	DHCP          bool                      `json:"dhcp"`
	NativeTUN     bool                      `json:"nativeTun,omitempty"`
	LatencyFirst  bool                      `json:"latencyFirst"`
	EnableKCP     bool                      `json:"enableKCP"`
	EnableQUIC    bool                      `json:"enableQUIC"`
	Encryption    *bool                     `json:"encryption,omitempty"`
	PrivateMode   *bool                     `json:"privateMode,omitempty"`
	MTU           int                       `json:"mtu,omitempty"`
	// ConfigTOML is the official easytier-core configuration kept verbatim
	// for the external-core mode.
	ConfigTOML string `json:"configToml,omitempty"`
	// RPCPortal overrides the core's RPC portal; empty is the default.
	RPCPortal    string                    `json:"rpcPortal,omitempty"`
	JoinSelector bool                      `json:"joinSelector"`
	Web           bool                      `json:"web"`
	Peers         []string                  `json:"peers,omitempty"`
	ProxyNetworks []string                  `json:"proxyNetworks,omitempty"`
	ExitNodes     []string                  `json:"exitNodes,omitempty"`
	Routes        []string                  `json:"routes,omitempty"`
	Forwards      []coreapi.EasyTierForward `json:"forwards,omitempty"`
}

func (et EasyTier) ActiveProfile() EasyTierProfile {
	for _, p := range et.Profiles {
		if p.ID == et.Active {
			return p
		}
	}
	return EasyTierProfile{}
}

func (s *Settings) normalizeRouting() error {
	seen := make(map[[2]string]bool)
	for i := range s.ProxySequences {
		r := &s.ProxySequences[i]
		key := [2]string{r.ProfileUID, r.Group}
		if seen[key] || r.Group == "" || r.ProfileUID == "" {
			return errors.New("invalid or duplicate priority group")
		}
		seen[key] = true
		if r.TestURL != "" {
			u, err := url.Parse(r.TestURL)
			if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
				return errors.New("invalid probe URL")
			}
		}
		if r.IntervalSec == 0 {
			r.IntervalSec = 30
		}
		if r.TimeoutMs == 0 {
			r.TimeoutMs = 5000
		}
		if r.MaxFailures == 0 {
			r.MaxFailures = 2
		}
		if r.RecoverHits == 0 {
			r.RecoverHits = 2
		}
		if r.IntervalSec < 1 || r.IntervalSec > 86400 || r.TimeoutMs < 1 || r.TimeoutMs > 60000 || r.MaxFailures < 1 || r.RecoverHits < 1 {
			return errors.New("invalid priority group thresholds")
		}
		names := map[string]bool{}
		for _, n := range r.Order {
			if n == "" || names[n] {
				return errors.New("invalid or duplicate priority node")
			}
			names[n] = true
		}
	}
	e := &s.EasyTier
	switch e.Mode {
	case "":
		e.Mode = "off"
	case "off", "embedded", "system", "external":
	default:
		return errors.New("invalid EasyTier mode")
	}
	switch e.Priority {
	case "":
		e.Priority = "ask"
	case "ask", "easytier", "tailscale":
	default:
		return errors.New("invalid mesh route priority")
	}
	ids := map[string]bool{}
	for i := range e.Profiles {
		p := &e.Profiles[i]
		if p.ID == "" || ids[p.ID] || len(p.ID) > 128 || strings.ContainsAny(p.ID, "/\\\x00\r\n") {
			return errors.New("invalid or duplicate EasyTier profile ID")
		}
		ids[p.ID] = true
		if p.ProxyName == "" {
			p.ProxyName = "EasyTier"
		}
		if strings.ContainsAny(p.ProxyName, " ,\t\r\n@/:?#%") {
			return errors.New("invalid EasyTier proxy name")
		}
		switch strings.ToUpper(p.ProxyName) {
		case "REJECT", "DIRECT", "GLOBAL", "REJECT-DROP", "COMPATIBLE", "PASS", "DNS":
			return errors.New("reserved EasyTier proxy name")
		}
		p.TLDDNSZone = strings.ToLower(strings.Trim(p.TLDDNSZone, " ."))
		if p.TLDDNSZone != "" && !validHostname(p.TLDDNSZone) {
			return errors.New("invalid EasyTier DNS suffix")
		}
		for _, peer := range p.Peers {
			u, err := url.Parse(peer)
			if err != nil || u.User != nil || u.Scheme == "" || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
				return errors.New("invalid EasyTier peer URL or credentials in peer URL")
			}
		}
		for _, list := range [][]string{p.Routes, p.ProxyNetworks} {
			for _, raw := range list {
				r, err := netip.ParsePrefix(raw)
				if err != nil || !r.Addr().Is4() || r.Bits() == 0 || !r.Masked().Addr().IsGlobalUnicast() {
					return fmt.Errorf("invalid IPv4 mesh subnet: %s", raw)
				}
			}
		}
	}
	if e.Mode == "embedded" {
		if !ids[e.Active] {
			return errors.New("select an EasyTier network profile")
		}
		p := e.ActiveProfile()
		if p.NativeTUN {
			net, err := netip.ParsePrefix(p.IPv4)
			if err != nil || p.Web || p.DHCP || !net.Addr().Is4() || !net.Addr().IsPrivate() || net.Bits() < 16 || net.Bits() > 30 || net.Addr() == net.Masked().Addr() {
				return errors.New("EasyTier native TUN requires a fixed private IPv4 address with a /16 to /30 prefix")
			}
			if len(p.Forwards) != 0 || len(p.ProxyNetworks) != 0 || len(p.ExitNodes) != 0 {
				return errors.New("use a dedicated EasyTier profile without exit nodes, advertised networks or port forwards for native TUN")
			}
		}
		if !p.Web && strings.TrimSpace(p.NetworkName) == "" {
			return errors.New("missing EasyTier network name")
		}
	}
	if e.Mode == "external" {
		if !ids[e.Active] {
			return errors.New("select an EasyTier network profile")
		}
		if strings.TrimSpace(e.ActiveProfile().ConfigTOML) == "" {
			return errors.New("external EasyTier profile needs a config.toml")
		}
	}
	if e.Mode != "off" && !e.Coexist && (s.Tailscale.Mode == "system" || s.Tailscale.Mode == "embedded") {
		return errors.New("enable EasyTier coexistence before using both networks")
	}
	return nil
}
