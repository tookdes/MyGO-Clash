package config

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// EasyTier profiles are device-local. The settings store seals imported
// TOML on disk and restores it only in memory.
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
	ID   string `json:"id"`
	Name string `json:"name"`
	// ConfigTOML is the official easytier-core configuration kept verbatim
	// for the external-core mode.
	ConfigTOML string `json:"configToml,omitempty"`
	// RPCPortal overrides the core's RPC portal; empty is the default.
	RPCPortal string `json:"rpcPortal,omitempty"`
}

func (et EasyTier) ActiveProfile() EasyTierProfile {
	for _, p := range et.Profiles {
		if p.ID == et.Active {
			return p
		}
	}
	return EasyTierProfile{}
}

func validChain(c ProxyChain) bool {
	// Match may be a literal (including a malformed regexp). Global rules
	// cannot override a profile's existing dialer-proxy.
	return strings.TrimSpace(c.Match) != "" && strings.TrimSpace(c.Through) != "" &&
		(!c.Replace || strings.TrimSpace(c.ProfileUID) != "")
}

func validEasyTierID(id string) bool {
	return strings.TrimSpace(id) != "" && len(id) <= 128 && !strings.ContainsAny(id, "/\\\x00\r\n")
}

func (s *Settings) normalizeRouting(previous []coreapi.Sequence) error {
	for _, c := range s.ProxyChains {
		if !validChain(c) {
			return errors.New("invalid proxy chain")
		}
	}
	seen := make(map[[2]string]bool)
	for i := range s.ProxySequences {
		r := &s.ProxySequences[i]
		key := [2]string{r.ProfileUID, r.Group}
		if seen[key] || strings.TrimSpace(r.Group) == "" || strings.TrimSpace(r.ProfileUID) == "" {
			return errors.New("invalid or duplicate priority group")
		}
		seen[key] = true
		// Legacy empty rules must stay fail-closed until explicitly fixed
		// or disabled. Never turn one into a normal selector during a load.
		if r.Enabled && len(r.Order) == 0 && !slices.ContainsFunc(previous, func(old coreapi.Sequence) bool {
			return old.Enabled && len(old.Order) == 0 && old.ProfileUID == r.ProfileUID && old.Group == r.Group
		}) {
			return errors.New("select at least one node before enabling priority order")
		}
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
			if strings.TrimSpace(n) == "" || names[n] {
				return errors.New("invalid or duplicate priority node")
			}
			names[n] = true
		}
	}
	e := &s.EasyTier
	switch e.Mode {
	case "", "embedded":
		// The embedded WASM node is gone; an old profile cannot be carried
		// over to the external core (different config format), so it is
		// turned off and the user re-imports a config.toml as External.
		e.Mode = "off"
	case "off", "system", "external":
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
		if !validEasyTierID(p.ID) || ids[p.ID] {
			return errors.New("invalid or duplicate EasyTier profile ID")
		}
		if _, err := coreapi.EasyTierRPC(p.RPCPortal); err != nil {
			return err
		}
		ids[p.ID] = true
	}
	if e.Mode == "external" {
		if !ids[e.Active] {
			return errors.New("select an EasyTier network profile")
		}
		p := e.ActiveProfile()
		if strings.TrimSpace(p.ConfigTOML) == "" {
			return errors.New("external EasyTier profile needs a config.toml")
		}
	}
	if e.Mode != "off" && !e.Coexist && (s.Tailscale.Mode == "system" || s.Tailscale.Mode == "embedded") {
		return errors.New("enable EasyTier coexistence before using both networks")
	}
	return nil
}
