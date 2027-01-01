package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/easynet"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"go4.org/netipx"
)

// A single observer serves every window. Never start a second network node
// in the GUI or use telemetry changes as a reason to restart the core.
type easyTierManager struct {
	a              *App
	save           sync.Mutex
	mu             sync.RWMutex
	profile, iface string
	network        [32]byte // invalidates records even if an edited profile keeps its ID
	snapshot       coreapi.EasyTierStatus
	dns            peerDNSCache
	owner          *coreapi.Client // external observations belong to one core
	dnsRevision    uint64          // guarded by a.applyMu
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

func (m *easyTierManager) dnsSnapshot(routes appliedRoutes) (*coreapi.EasyTierDNS, error) {
	if routes.easyTier == nil || !routes.easyTier.MagicDNS {
		return nil, nil
	}
	hosts, err := enhance.MeshDNSHosts(routes.tailnet, *routes.easyTier)
	if err != nil {
		return nil, err
	}
	m.dnsRevision++
	return &coreapi.EasyTierDNS{Name: enhance.MeshDNSName, Revision: m.dnsRevision, Hosts: hosts}, nil
}

func (m *easyTierManager) coreConfig(e config.EasyTier, routes appliedRoutes) (*coreapi.EasyTierConfig, error) {
	dns, err := m.dnsSnapshot(routes)
	if err != nil {
		return nil, err
	}
	if e.Mode != "external" {
		if dns != nil {
			return &coreapi.EasyTierConfig{DNS: dns}, nil
		}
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
		Enabled: true, External: true, ID: p.ID, DNS: dns,
		ConfigTOML: p.ConfigTOML, RPCPortal: p.RPCPortal,
	}, nil
}

// Keep the native subnet separate from remote advertisements. Peers in
// that subnet do not change the routing configuration as they come and go.
func meshInput(e config.EasyTier, st coreapi.EasyTierStatus) *enhance.EasyTier {
	return meshWithDNS(e, st, nil, nil)
}

// Keep explicit endpoint and native routes outside these budgets. Limit
// sparse advertisements as well as contiguous ones, and count peer /32s
// against the same rule budget as advertised subnets.
const (
	maxLearnedRoutes = 1024
	maxAdvertisedIPs = 1 << 16
)

func meshWithDNS(e config.EasyTier, st coreapi.EasyTierStatus, dns *peerDNSCache, refresh context.Context, privateZones ...string) *enhance.EasyTier {
	if e.Mode != "system" && e.Mode != "external" {
		return nil
	}
	out := &enhance.EasyTier{Mode: e.Mode, Priority: e.Priority, MagicDNS: e.MagicDNS, Zone: "et.net"}
	if e.Mode == "external" {
		// EasyTier's hole-punching talks to the peers' public addresses, so
		// those must bypass the core's TUN even while the EasyTier core is
		// still starting: otherwise its STUN and connector traffic is
		// hijacked onto the proxy TUN, NAT mapping breaks and it can only
		// fall back to a relay. Domain peer hosts also bypass Fake-IP so
		// easytier-core dials the real endpoint rather than 198.18.x.y.
		info, err := easynet.InspectConfig(e.ActiveProfile().ConfigTOML)
		if err != nil {
			return nil
		}
		out.Routes, out.PeerHosts = dns.endpoints(info, refresh, privateZones...)
		if info.Flags.NoTUN {
			// No OS route to the virtual network exists in this mode.
			if len(out.Routes) == 0 && len(out.PeerHosts) == 0 {
				return nil
			}
			out.MagicDNS = false
			return out
		}
	}
	// Preserve stable exclusions across status polls. ApplyMesh adds an
	// exception where a Windows/macOS TUN route would outrank the OS route.
	// Linux AutoRedirect needs all effective subnets excluded from nftables.
	out.TunExclusions = append([]string{}, out.Routes...)
	if st.Source != e.Mode || st.BackendState != "Running" {
		slices.Sort(out.Routes)
		out.Routes = slices.Compact(out.Routes)
		if out.MagicDNS || e.Mode == "external" && (len(out.Routes) > 0 || len(out.PeerHosts) > 0) {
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
	// Check the union as well: a peer can split a forbidden /15 into
	// two /16 advertisements. Preserve original OS prefix lengths for
	// protectMeshRoutes, and keep configured endpoints outside this set.
	seen := make(map[netip.Prefix]bool)
	var prefixes []netip.Prefix
	for _, raw := range st.Routes {
		if p, valid := easynet.MeshRoute(raw); valid && !seen[p] && p.Bits() < 32 && !(native.Contains(p.Addr()) && p.Bits() >= native.Bits()) {
			if len(prefixes) == maxLearnedRoutes {
				// Never accept an arbitrary partial union that could bypass
				// the split-prefix check. Peer reachability remains separate.
				prefixes = nil
				break
			}
			seen[p] = true
			prefixes = append(prefixes, p)
		}
	}
	var learned, accepted netipx.IPSetBuilder
	for _, p := range prefixes {
		learned.AddPrefix(p)
	}
	if union, err := learned.IPSet(); err == nil {
		budget := maxAdvertisedIPs
		parts := union.Prefixes()
		// Prefer smaller networks, independent of CLI row order.
		slices.SortStableFunc(parts, func(a, b netip.Prefix) int { return b.Bits() - a.Bits() })
		for _, p := range parts {
			size := 1 << (32 - p.Bits())
			if size <= budget && p.Bits() >= 16 {
				accepted.AddPrefix(p)
				budget -= size
			}
		}
	}
	covered, err := accepted.IPSet()
	if err != nil {
		return nil
	}
	remaining := maxLearnedRoutes
	for _, p := range prefixes {
		if covered.ContainsPrefix(p) {
			out.Routes = append(out.Routes, p.String())
			remaining--
		}
	}
	// Use the same live RPC sample for DNS and routes. Duplicate names are
	// ambiguous even if one peer is listed more often: never pick a winner.
	if out.MagicDNS {
		out.MagicHosts = meshHostRecords(st, out.Zone)
	}
	var peers []string
	for _, p := range st.Peers {
		ip, err := netip.ParseAddr(p.IPv4)
		if err == nil && easynet.IsOverlayIPv4(ip) && !native.Contains(ip) && !covered.Contains(ip) {
			peers = append(peers, ip.String()+"/32")
		}
	}
	slices.Sort(peers)
	peers = slices.Compact(peers)
	out.Routes = append(out.Routes, peers[:min(remaining, len(peers))]...)
	slices.Sort(out.Routes)
	out.Routes = slices.Compact(out.Routes)
	return out
}

func meshHostRecords(st coreapi.EasyTierStatus, zone string) map[string]netip.Addr {
	records := map[string]netip.Addr{}
	add := func(raw, address string) {
		label := strings.TrimSuffix(strings.ToLower(strings.TrimSuffix(raw, ".")), "."+zone)
		name := label + "." + zone
		ip, err := netip.ParseAddr(address)
		if err != nil || !easynet.IsOverlayIPv4(ip) || strings.Contains(label, ".") || !enhance.ValidMeshHost(name) {
			return
		}
		if old, ok := records[name]; ok && old != ip {
			ip = netip.Addr{}
		}
		records[name] = ip
	}
	add(st.Hostname, st.IPv4)
	for _, p := range st.Peers {
		add(p.Hostname, p.IPv4)
	}
	for k, v := range records {
		if !v.IsValid() {
			delete(records, k)
		}
	}
	if len(records) == 0 {
		return nil
	}
	return records
}

// cachedRoutes never starts or waits on DNS, even on a cold cache.
func (m *easyTierManager) cachedRoutes(e config.EasyTier) *enhance.EasyTier {
	return m.routesWithDNS(e, nil)
}

func meshNetwork(e config.EasyTier) [32]byte {
	if e.Mode != "external" {
		return [32]byte{}
	}
	p := e.ActiveProfile()
	return sha256.Sum256([]byte(p.ConfigTOML + "\x00" + p.RPCPortal))
}

func (m *easyTierManager) routesWithDNS(e config.EasyTier, refresh context.Context) *enhance.EasyTier {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	st, owner := m.snapshot, m.owner
	if m.profile != e.Active || m.iface != e.Interface || owner != nil && m.network != meshNetwork(e) {
		st = coreapi.EasyTierStatus{}
	}
	m.mu.RUnlock()
	if e.Mode == "external" && owner != nil && owner != m.a.core.Control() {
		st = coreapi.EasyTierStatus{}
	}
	var privateZones []string
	if m.a != nil && m.a.ts != nil {
		privateZones = suffixesOf(m.a.ts.current())
	}
	return meshWithDNS(e, st, &m.dns, refresh, privateZones...)
}

// sameMeshRoutes ignores name-only changes inside existing prefixes. New
// /32s, subnet changes and endpoint changes still take the full route path.
func sameMeshRoutes(a, b *enhance.EasyTier) bool {
	if a == nil || b == nil {
		return a == b
	}
	left, right := *a, *b
	left.MagicHosts, right.MagicHosts = nil, nil
	return reflect.DeepEqual(left, right)
}

// Update only an already committed route set. Failed IPC is retried on the
// next poll, not via an expensive full apply. A revision protects against
// delayed requests reaching the host after an intervening commit.
func (m *easyTierManager) publishDNS(ctx context.Context, owner *coreapi.Client, e config.EasyTier, after *enhance.EasyTier) bool {
	m.a.applyMu.Lock()
	defer m.a.applyMu.Unlock()
	if ctx.Err() != nil || owner != m.a.core.Control() || !reflect.DeepEqual(e, m.a.settings.Get().EasyTier) {
		return false
	}
	routes := m.a.lastRoutes
	if !sameMeshRoutes(routes.easyTier, after) {
		return false
	}
	routes.easyTier = after
	dns, err := m.dnsSnapshot(routes)
	if err != nil || dns == nil {
		return false
	}
	job, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := owner.UpdateEasyTierDNS(job, dns); err != nil {
		return false
	}
	m.a.lastRoutes.easyTier = after
	return true
}

// Only watch after the host has applied the initial configuration. On
// restart its cancellation also invalidates samples waiting to be published.
func (m *easyTierManager) watch(ctx context.Context, owner *coreapi.Client) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	// Compare consecutive observations, not two cache reads in the same tick:
	// a concurrent runtime preview may already have refreshed the cache.
	m.a.applyMu.Lock()
	previous := m.a.lastRoutes.easyTier
	var retryDNS bool
	m.a.applyMu.Unlock()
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
		if !reflect.DeepEqual(settings.EasyTier, m.a.settings.Get().EasyTier) {
			continue
		}
		if observed {
			m.mu.Lock()
			if ctx.Err() != nil {
				m.mu.Unlock()
				return
			}
			m.profile, m.iface, m.snapshot, m.owner = e.Active, e.Interface, st, owner
			m.network = meshNetwork(e)
			m.mu.Unlock()
		}
		// DNS recovery is independent of transient status RPC failures.
		after := m.routesWithDNS(e, ctx)
		if ctx.Err() == nil && reflect.DeepEqual(settings.EasyTier, m.a.settings.Get().EasyTier) && (retryDNS || !reflect.DeepEqual(previous, after)) {
			if !sameMeshRoutes(previous, after) {
				m.a.scheduleRoutes()
				retryDNS = false
			} else {
				// A lost response can mean the host did commit. Republish the
				// next sample even if the records returned to their old values.
				retryDNS = !m.publishDNS(ctx, owner, e, after)
			}
			previous = after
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
