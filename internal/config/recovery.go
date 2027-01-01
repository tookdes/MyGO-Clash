package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/secure"
)

// Preserve the exact input, including unknown fields, before a repair. With
// a key, ReadFile(path, recoveryLabel) restores the original JSON bytes;
// never write a second plaintext copy of a legacy secret during migration.
const recoveryLabel = "settings/pre-repair"

const recoveryKeep = 5

var recoveryName = regexp.MustCompile(`^([0-9a-f]{64})(?:-[1-9][0-9]*)?\.bak$`)

func (s *Store) backupOriginal(data []byte) (string, error) {
	base := fmt.Sprintf("%s.pre-repair-%x", s.path, sha256.Sum256(data))
	stored := data
	if s.sealer != nil {
		stored = s.sealer.Seal(data, recoveryLabel)
	}
	for n := 0; ; n++ {
		path := base + ".bak"
		if n > 0 {
			path = fmt.Sprintf("%s-%d.bak", base, n)
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			err = secure.CreateFileAtomic(path, stored)
			if errors.Is(err, os.ErrExist) {
				continue // another writer got the name first
			}
			return path, err
		}
		if err != nil {
			return "", err
		}
		// A collision (including a symlink, damaged or foreign archive)
		// neither authorizes replacement nor prevents a fresh backup.
		if info.Mode().IsRegular() && info.Size() == int64(len(stored)) {
			if old, err := s.readOriginal(path); err == nil && bytes.Equal(old, data) {
				return path, nil
			}
		}
	}
}

func (s *Store) readOriginal(path string) ([]byte, error) {
	if s.sealer != nil {
		return s.sealer.ReadFile(path, recoveryLabel)
	}
	return os.ReadFile(path)
}

// Only run after the repaired settings have committed. Never count unknown,
// damaged or foreign files towards the limit, or evict the current original.
func (s *Store) pruneOriginals(current string) {
	dir, prefix := filepath.Dir(s.path), filepath.Base(s.path)+".pre-repair-"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var older []os.FileInfo
	for _, entry := range entries {
		suffix, ok := strings.CutPrefix(entry.Name(), prefix)
		if !ok || entry.Name() == filepath.Base(current) || !recoveryName.MatchString(suffix) {
			continue
		}
		if info, err := os.Lstat(filepath.Join(dir, entry.Name())); err == nil && info.Mode().IsRegular() {
			older = append(older, info)
		}
	}
	if len(older) < recoveryKeep {
		return
	}
	slices.SortStableFunc(older, func(a, b os.FileInfo) int { return b.ModTime().Compare(a.ModTime()) })
	keep := recoveryKeep - 1
	for _, info := range older {
		path := filepath.Join(dir, info.Name())
		data, err := s.readOriginal(path)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != info.Name()[len(prefix):len(prefix)+64] {
			continue
		}
		if obj := bytes.TrimSpace(data); len(obj) == 0 || obj[0] != '{' || !utf8.Valid(obj) || !json.Valid(obj) {
			continue
		}
		if keep > 0 {
			keep--
			continue
		}
		if now, err := os.Lstat(path); err == nil && os.SameFile(info, now) && now.ModTime().Equal(info.ModTime()) && now.Size() == info.Size() {
			_ = os.Remove(path)
		}
	}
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
		return err == nil && u.Hostname() != "" && oneOf(u.Scheme, "https", "http")
	}
	if !validLatencyURL(s.Latency.URL) {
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
