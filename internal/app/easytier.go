package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/easynet"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
)

// A single observer serves every window. Never start a second network node
// in the GUI or use telemetry changes as a reason to restart the core.
type easyTierManager struct {
	a              *App
	save           sync.Mutex
	mu             sync.RWMutex
	profile, iface string
	snapshot       coreapi.EasyTierStatus
}

func etSecret(id string, web bool) string {
	if web {
		return "easytier/web/" + id
	}
	return "easytier/key/" + id
}

func (m *easyTierManager) hasSecret(id string, web bool) bool {
	return m != nil && m.a.secrets != nil && m.a.secrets.Has(etSecret(id, web))
}
func (m *easyTierManager) status() coreapi.EasyTierStatus {
	if m == nil {
		return coreapi.EasyTierStatus{Source: "off", BackendState: "Stopped"}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snapshot
}

func (m *easyTierManager) coreConfig(e config.EasyTier) (*coreapi.EasyTierConfig, error) {
	if e.Mode != "external" {
		return nil, nil
	}
	p := e.ActiveProfile()
	if p.ID == "" {
		return nil, errors.New("no active EasyTier network")
	}
	if strings.TrimSpace(p.ConfigTOML) == "" {
		return nil, errors.New("external EasyTier profile needs a config.toml")
	}
	// The official config.toml goes through verbatim; the external core
	// runs it and creates its own TUN.
	return &coreapi.EasyTierConfig{
		Enabled: true, External: true, ID: p.ID, Hostname: p.Hostname,
		ConfigTOML: p.ConfigTOML, RPCPortal: p.RPCPortal,
	}, nil
}

// Only explicit network routes and individual peer addresses are accepted.
// A remote peer advertising 0/0 or an arbitrary LAN does not grant itself
// permission to redirect traffic. The user can opt in via Routes.
func meshInput(e config.EasyTier, st coreapi.EasyTierStatus) *enhance.EasyTier {
	if e.Mode != "system" && e.Mode != "external" {
		return nil
	}
	out := &enhance.EasyTier{Mode: e.Mode, Priority: e.Priority, MagicDNS: e.MagicDNS, Zone: "et.net"}
	if e.Mode == "external" {
		// EasyTier's hole-punching talks to the peers' public addresses, so
		// those must bypass the core's TUN even while the EasyTier core is
		// still starting: otherwise its STUN and connector traffic is
		// hijacked onto the proxy TUN, NAT mapping breaks and it can only
		// fall back to a relay.
		p := e.ActiveProfile()
		out.Routes = append(out.Routes, peerPublicAddrs(p.ConfigTOML)...)
	}
	if st.Source != e.Mode || st.BackendState != "Running" {
		slices.Sort(out.Routes)
		out.Routes = slices.Compact(out.Routes)
		if e.Mode == "external" && len(out.Routes) > 0 {
			return out
		}
		return nil
	}
	// Keep only real, non-default IPv4 subnets: a peer advertising 0/0 or an
	// arbitrary LAN does not grant itself permission to redirect traffic.
	for _, raw := range st.Routes {
		if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is4() && p.Bits() > 0 && p.Bits() < 32 && !p.Addr().IsUnspecified() {
			out.Routes = append(out.Routes, p.Masked().String())
		}
	}
	for _, p := range st.Peers {
		if ip, err := netip.ParseAddr(p.IPv4); err == nil && easynet.IsOverlayIPv4(ip) {
			out.Routes = append(out.Routes, ip.String()+"/32")
		}
	}
	slices.Sort(out.Routes)
	out.Routes = slices.Compact(out.Routes)
	return out
}

// peerAddrCache caches the resolved public addresses of the external core's
// peers, keyed by the config.toml they came from, so the every-5-seconds
// watch does not re-resolve the same DNS names.
var peerAddrCache struct {
	sync.Mutex
	key   string
	addrs []string
}

// peerPublicAddrs extracts the [[peer]] URIs from an easytier-core config
// and resolves their hosts to public IPv4 /32s for route exclusion.
func peerPublicAddrs(toml string) []string {
	toml = strings.TrimSpace(toml)
	if toml == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(toml))
	key := hex.EncodeToString(sum[:])
	peerAddrCache.Lock()
	if peerAddrCache.key == key {
		out := peerAddrCache.addrs
		peerAddrCache.Unlock()
		return out
	}
	peerAddrCache.Unlock()

	addrs := resolvePeerAddrs(toml)

	peerAddrCache.Lock()
	peerAddrCache.key, peerAddrCache.addrs = key, addrs
	peerAddrCache.Unlock()
	return addrs
}

func resolvePeerAddrs(toml string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(toml, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "uri") {
			continue
		}
		_, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		u, err := url.Parse(v)
		if err != nil {
			continue
		}
		host := u.Hostname()
		if host == "" {
			continue
		}
		add := func(cidr string) {
			if !seen[cidr] {
				seen[cidr] = true
				out = append(out, cidr)
			}
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
			add(ip.String() + "/32")
			continue
		}
		for _, ip := range directLookup(host) {
			add(ip + "/32")
		}
	}
	slices.Sort(out)
	return out
}

// directResolver resolves names over public DNS, bypassing the core's TUN
// and its fake-ip or DNS hijack, so peer addresses come back as their real
// public IPs.
var directResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: 3 * time.Second}
		return d.DialContext(ctx, "udp", "223.5.5.5:53")
	},
}

func directLookup(host string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := directResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil
	}
	var out []string
	for _, ip := range ips {
		if ip4 := ip.IP.To4(); ip4 != nil {
			out = append(out, ip4.String())
		}
	}
	return out
}

func (m *easyTierManager) routes(e config.EasyTier) *enhance.EasyTier {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.profile != e.Active || m.iface != e.Interface {
		return meshInput(e, coreapi.EasyTierStatus{})
	}
	return meshInput(e, m.snapshot)
}

func (m *easyTierManager) watch(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		e := m.a.settings.Get().EasyTier
		st := coreapi.EasyTierStatus{Source: "off", BackendState: "Stopped"}
		switch e.Mode {
		case "system":
			st = easynet.SystemStatus(ctx, e.Interface)
		case "embedded", "external":
			st = coreapi.EasyTierStatus{Source: e.Mode, BackendState: "Starting"}
			if c := m.a.core.Client(); c != nil && m.a.core.State().Features >= coreapi.FeatureLevel {
				job, cancel := context.WithTimeout(ctx, 3*time.Second)
				got, err := c.EasyTierStatus(job)
				cancel()
				if err == nil && got.Source == e.Mode {
					st = got
				}
			}
		}
		if ctx.Err() != nil {
			return
		}
		if reflect.DeepEqual(e, m.a.settings.Get().EasyTier) {
			before := m.routes(e)
			m.mu.Lock()
			m.profile, m.iface, m.snapshot = e.Active, e.Interface, st
			m.mu.Unlock()
			if after := m.routes(e); !reflect.DeepEqual(before, after) {
				m.a.scheduleApply()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *App) saveEasyTier(ctx context.Context, next config.EasyTier, secret string) error {
	a.et.save.Lock()
	defer a.et.save.Unlock()
	old := a.settings.Get().EasyTier
	p := next.ActiveProfile()
	key := etSecret(p.ID, p.Web)
	previous := a.secrets.Get(key)
	change := secret != "" && p.ID != "" && next.Mode == "embedded"
	if change {
		if err := a.secrets.Set(key, secret); err != nil {
			return err
		}
	}
	_, cur, err := a.settings.Update(func(s *config.Settings) { s.EasyTier = next })
	if err != nil {
		if change {
			_ = a.secrets.Set(key, previous)
		}
		return err
	}
	if err = a.applyConfig(ctx); err != nil {
		if change {
			_ = a.secrets.Set(key, previous)
		}
		_, _, undo := a.settings.Update(func(s *config.Settings) {
			if reflect.DeepEqual(s.EasyTier, cur.EasyTier) {
				s.EasyTier = old
			}
		})
		a.main.refresh()
		return errors.Join(err, undo)
	}
	for _, removed := range old.Profiles {
		if !slices.ContainsFunc(cur.EasyTier.Profiles, func(v config.EasyTierProfile) bool { return v.ID == removed.ID }) {
			for _, web := range []bool{false, true} {
				if a.secrets.Has(etSecret(removed.ID, web)) {
					err = errors.Join(err, a.secrets.Set(etSecret(removed.ID, web), ""))
				}
			}
		}
	}
	_ = SettingsEvent.Broadcast(cur)
	a.main.refresh()
	return err
}
