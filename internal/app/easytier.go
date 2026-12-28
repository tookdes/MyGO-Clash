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
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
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
	owner          *coreapi.Client // external observations belong to one core
}

func etSecret(id string, web bool) string {
	if web {
		return "easytier/web/" + id
	}
	return "easytier/key/" + id
}

func (m *easyTierManager) status() coreapi.EasyTierStatus {
	if m == nil {
		return coreapi.EasyTierStatus{Source: "off", BackendState: "Stopped"}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snapshot
}

// effectiveEasyTier isolates a blocked mesh from the normal proxy. A saved
// profile may be restored or opened with a different privilege level.
func (a *App) effectiveEasyTier(st config.Settings) (config.EasyTier, *Notice) {
	e := st.EasyTier
	blocked := func(message, action, page string) (config.EasyTier, *Notice) {
		return config.EasyTier{Mode: "off"}, &Notice{Level: "warning", Message: "EasyTier: " + message, Action: action, Page: page}
	}
	if e.Mode != "off" && !e.Coexist && (st.Tailscale.Mode == "system" || st.Tailscale.Mode == "embedded") {
		return blocked("enable coexistence before using both networks", "", "easytier")
	}
	if e.Mode != "external" {
		return e, nil
	}
	p := e.ActiveProfile()
	info, err := easynet.InspectConfig(p.ConfigTOML)
	if err != nil || strings.TrimSpace(p.ConfigTOML) == "" {
		return blocked("invalid config.toml", "", "easytier")
	}
	if _, err := coreapi.EasyTierRPC(p.RPCPortal); err != nil {
		return blocked(err.Error(), "", "easytier")
	}
	if !info.NeedsTUN() || (a.core != nil && a.core.State().Privileged) {
		return e, nil
	}
	if st.CoreMode == "sidecar" {
		return blocked(locales.AdvCoreMode()+" → "+locales.AdvCoreAuto()+" / "+locales.AdvCoreService(), "open-advanced", "settings/advanced")
	}
	svc := a.snapshot().Service
	if svc.Outdated {
		return blocked(tr(a, "serviceOutdated"), "repair-service", "settings/network")
	}
	if svc.Installed {
		return blocked(locales.ServiceCoreInSidecar(), "repair-service", "settings/network")
	}
	return blocked(tr(a, "tunNeedsService"), "install-service", "settings/network")
}

// A service can become available while the sidecar is running. Never turn
// on Clash TUN or override a deliberate sidecar-only setting for EasyTier.
func (a *App) moveEasyTierToService(st config.Settings) bool {
	if st.EasyTier.Mode != "external" || st.CoreMode == "sidecar" || a.core == nil || a.core.State().Privileged || !a.snapshot().Service.Usable() {
		return false
	}
	info, err := easynet.InspectConfig(st.EasyTier.ActiveProfile().ConfigTOML)
	return err == nil && info.NeedsTUN()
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
		Enabled: true, External: true, ID: p.ID,
		ConfigTOML: p.ConfigTOML, RPCPortal: p.RPCPortal,
	}, nil
}

// Keep the native subnet separate from remote advertisements. Peers in
// that subnet do not change the routing configuration as they come and go.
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
		if info, err := easynet.InspectConfig(p.ConfigTOML); err == nil && info.Flags.NoTUN {
			// No OS route to the virtual network exists in this mode.
			if len(out.Routes) == 0 {
				return nil
			}
			out.MagicDNS = false
			return out
		}
	}
	if runtime.GOOS == "darwin" {
		// EasyTier installs its own more-specific OS routes. A status poll
		// must never tear down mihomo's default routes. Only configured
		// peer endpoints are known before the first TUN starts. Keep the
		// empty slice non-nil even with no configured public endpoints.
		out.TunExclusions = append([]string{}, out.Routes...)
	}
	if st.Source != e.Mode || st.BackendState != "Running" {
		slices.Sort(out.Routes)
		out.Routes = slices.Compact(out.Routes)
		if e.Mode == "external" && len(out.Routes) > 0 {
			return out
		}
		return nil
	}
	// Reject invalid observations individually; never hand a bad prefix to
	// MeshPrefixes, whose strict rejection is appropriate for explicit rules.
	var native netip.Prefix
	if p, valid := easynet.MeshRoute(st.NativePrefix); valid && p.Bits() < 32 {
		ip, err := netip.ParseAddr(st.IPv4)
		if err == nil && p.Contains(ip) {
			native, out.NativePrefix = p, p.String()
			out.Routes = append(out.Routes, out.NativePrefix)
		}
	}
	var covered []netip.Prefix
	for _, raw := range st.Routes {
		if p, valid := easynet.MeshRoute(raw); valid && p.Bits() < 32 && !(native.Contains(p.Addr()) && p.Bits() >= native.Bits()) {
			out.Routes = append(out.Routes, p.String())
			covered = append(covered, p)
		}
	}
	for _, p := range st.Peers {
		ip, err := netip.ParseAddr(p.IPv4)
		if err == nil && easynet.IsOverlayIPv4(ip) && !native.Contains(ip) && !slices.ContainsFunc(covered, func(r netip.Prefix) bool { return r.Contains(ip) }) {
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
	info, err := easynet.InspectConfig(toml)
	if err != nil {
		return nil
	}
	add := func(ip netip.Addr) {
		if easynet.IsOverlayIPv4(ip) {
			out = append(out, ip.String()+"/32")
		}
	}
	for _, peer := range append(info.Peer, info.Peers...) {
		u, err := url.Parse(peer.URI)
		if err != nil || u.Hostname() == "" || strings.EqualFold(u.Hostname(), "localhost") {
			continue
		}
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
			add(ip)
			continue
		}
		for _, raw := range directLookup(u.Hostname()) {
			ip, _ := netip.ParseAddr(raw)
			add(ip)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// directLookup resolves names over public DNS, bypassing the core's TUN and
// its fake-ip or DNS hijack, so peer addresses come back as their real
// public IPs. It tries several public resolvers in case one is blocked.
var directDNS = []string{"223.5.5.5:53", "119.29.29.29:53", "8.8.8.8:53", "1.1.1.1:53"}

func directLookup(host string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	for _, server := range directDNS {
		server := server
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(ctx, "udp", server)
			},
		}
		ips, err := r.LookupIPAddr(ctx, host)
		if err != nil {
			continue
		}
		var out []string
		for _, ip := range ips {
			if ip4 := ip.IP.To4(); ip4 != nil {
				out = append(out, ip4.String())
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func (m *easyTierManager) routes(e config.EasyTier) *enhance.EasyTier {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	st, owner := m.snapshot, m.owner
	if m.profile != e.Active || m.iface != e.Interface {
		st = coreapi.EasyTierStatus{}
	}
	m.mu.RUnlock()
	if e.Mode == "external" && owner != nil && owner != m.a.core.Control() {
		st = coreapi.EasyTierStatus{}
	}
	return meshInput(e, st)
}

// Only watch after the host has applied the initial configuration. On
// restart its cancellation also invalidates samples waiting to be published.
func (m *easyTierManager) watch(ctx context.Context, owner *coreapi.Client) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		settings := m.a.settings.Get()
		e, blocked := m.a.effectiveEasyTier(settings)
		st := coreapi.EasyTierStatus{Source: "off", BackendState: "Stopped"}
		if blocked != nil {
			st.Source, st.Error = settings.EasyTier.Mode, blocked.Message
		}
		observed := true
		switch e.Mode {
		case "system":
			st = easynet.SystemStatus(ctx, e.Interface)
		case "external":
			job, cancel := context.WithTimeout(ctx, 3*time.Second)
			got, err := owner.EasyTierStatus(job)
			cancel()
			// A failed status request says nothing about OS routes. Removing
			// and then re-adding them would recreate the Clash TUN twice.
			observed = err == nil && got.Source == e.Mode
			st = got
		}
		if ctx.Err() != nil {
			return
		}
		if observed && reflect.DeepEqual(settings.EasyTier, m.a.settings.Get().EasyTier) {
			before := m.routes(e)
			m.mu.Lock()
			if ctx.Err() != nil {
				m.mu.Unlock()
				return
			}
			m.profile, m.iface, m.snapshot, m.owner = e.Active, e.Interface, st, owner
			m.mu.Unlock()
			if after := m.routes(e); !reflect.DeepEqual(before, after) {
				m.a.scheduleRoutes()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *App) saveEasyTier(ctx context.Context, next config.EasyTier) error {
	a.et.save.Lock()
	defer a.et.save.Unlock()
	old := a.settings.Get().EasyTier
	if next.Mode == "external" {
		if _, err := easynet.InspectConfig(next.ActiveProfile().ConfigTOML); err != nil {
			return err
		}
	}
	_, cur, err := a.settings.Update(func(s *config.Settings) { s.EasyTier = next })
	if err != nil {
		return err
	}
	if a.moveEasyTierToService(cur) {
		a.startCore(ctx) // OnReady applies the saved configuration.
	} else if err = a.applyConfig(ctx); err != nil {
		_, _, undo := a.settings.Update(func(s *config.Settings) {
			if reflect.DeepEqual(s.EasyTier, cur.EasyTier) {
				s.EasyTier = old
			}
		})
		a.main.refresh()
		return errors.Join(err, undo)
	}
	if _, blocked := a.effectiveEasyTier(cur); blocked != nil {
		a.notify(*blocked)
	}
	// Remove old embedded credentials only when their profile is deleted.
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
