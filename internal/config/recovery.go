package config

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/secure"
)

// Preserve the exact input, including unknown fields, before a repair. With
// a key, ReadFile(path, recoveryLabel) restores the original JSON bytes;
// never write a second plaintext copy of a legacy secret during migration.
const recoveryLabel = "settings/pre-repair"

func (s *Store) backupOriginal(data []byte) error {
	path := fmt.Sprintf("%s.pre-repair-%x.bak", s.path, sha256.Sum256(data))
	if info, err := os.Lstat(path); err == nil {
		// Retrying after an interrupted migration must not overwrite a
		// previous archive, including one sealed under another key.
		if info.Mode().IsRegular() {
			old, err := os.ReadFile(path)
			if err == nil && s.sealer != nil {
				old, err = s.sealer.Unseal(old, recoveryLabel)
			}
			if err == nil && bytes.Equal(old, data) {
				return nil
			}
		}
		return errors.New("recovery archive already exists: " + path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.sealer != nil {
		return s.sealer.WriteFile(path, data, recoveryLabel)
	}
	return secure.WriteFileAtomic(path, data, 0600)
}

// Only for decoded local files after listener validation and successful
// decryption. Never invoked for patches, imports or settings updates.
func (s *Settings) recoverSettings() error {
	d := Defaults()
	if !hexColor.MatchString(s.Accent) {
		s.Accent = d.Accent
	}
	if net.ParseIP(s.SystemProxy.Host) == nil && !validHostname(s.SystemProxy.Host) {
		s.SystemProxy.Host = d.SystemProxy.Host
	}
	if s.Tun.MTU != 0 && (s.Tun.MTU < 576 || s.Tun.MTU > 65535) {
		s.Tun.MTU = d.Tun.MTU
	}
	s.Tun.RouteExcludeAddress = slices.DeleteFunc(s.Tun.RouteExcludeAddress, func(a string) bool {
		_, err := netip.ParsePrefix(a)
		return err != nil
	})
	validURL := func(raw string) bool {
		u, err := url.Parse(raw)
		return err == nil && u.Host != "" && oneOf(u.Scheme, "https", "http")
	}
	if !validURL(s.Latency.URL) {
		s.Latency.URL = d.Latency.URL
	}
	if !validURL(s.Subscriptions.SubStore) {
		s.Subscriptions.SubStore = ""
	}
	if !validURL(s.Sync.URL) || (!s.Sync.AllowInsecure && strings.HasPrefix(strings.ToLower(s.Sync.URL), "http:")) {
		s.Sync.Enabled, s.Sync.URL = false, ""
	}
	ts := &s.Tailscale
	ts.Profiles = slices.DeleteFunc(ts.Profiles, func(p TailscaleProfile) bool {
		if p.Control == "" || validURL(p.Control) {
			return false
		}
		// Never redirect an invalid custom control server to the public one.
		if p.ID == ts.Active {
			ts.Mode = "off"
		}
		return true
	})
	if len(ts.Profiles) == 0 {
		*ts = d.Tailscale
	}
	for i := range ts.Profiles {
		if !validHostname(ts.Profiles[i].Hostname) {
			ts.Profiles[i].Hostname = ""
		}
	}
	s.recoverRouting()
	return s.normalize(s.ProxySequences)
}

func (s *Settings) recoverRouting() {
	for i := range s.ProxyChains {
		if s.ProxyChains[i].ProfileUID == "" {
			s.ProxyChains[i].Replace = false // never effective for global chains
		}
	}
	s.ProxyChains = slices.DeleteFunc(s.ProxyChains, func(c ProxyChain) bool { return !validChain(c) })
	var rules []coreapi.Sequence
	index := map[[2]string]int{}
	for _, r := range s.ProxySequences {
		if strings.TrimSpace(r.ProfileUID) == "" || strings.TrimSpace(r.Group) == "" {
			continue
		}
		key := [2]string{r.ProfileUID, r.Group}
		// Ambiguous enabled policies must still claim their selector. An
		// empty allowlist blocks it until the user explicitly fixes it.
		blocked := coreapi.Sequence{ProfileUID: r.ProfileUID, Group: r.Group, Enabled: true}
		if i, ok := index[key]; ok {
			if rules[i].Enabled && r.Enabled {
				rules[i] = blocked
			}
			if rules[i].Enabled || !r.Enabled {
				continue
			}
		}
		one := Settings{ProxySequences: []coreapi.Sequence{r}}
		if err := one.normalizeRouting(one.ProxySequences); err != nil {
			if !r.Enabled {
				continue
			}
			r = blocked
		}
		if i, ok := index[key]; ok {
			rules[i] = r
		} else {
			index[key] = len(rules)
			rules = append(rules, r)
		}
	}
	s.ProxySequences = rules
	e := &s.EasyTier
	ids := map[string]bool{}
	e.Profiles = slices.DeleteFunc(e.Profiles, func(p EasyTierProfile) bool {
		if !validEasyTierID(p.ID) || ids[p.ID] {
			if e.Active == p.ID {
				e.Mode = "off"
			}
			return true
		}
		ids[p.ID] = true
		return false
	})
	for i := range e.Profiles {
		p := &e.Profiles[i]
		if _, err := coreapi.EasyTierRPC(p.RPCPortal); err != nil {
			p.RPCPortal = ""
			if p.ID == e.Active {
				e.Mode = "off"
			}
		}
	}
	if !ids[e.Active] {
		e.Active = ""
	}
	if !oneOf(e.Priority, "", "ask", "easytier", "tailscale") {
		e.Priority, e.Mode = "ask", "off"
	}
	if err := s.normalizeRouting(s.ProxySequences); err != nil {
		e.Mode = "off"
	}
}
