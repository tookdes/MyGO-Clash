package app

import (
	"context"
	"errors"
	"net/netip"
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
	if e.Mode != "embedded" {
		return nil, nil
	}
	p := e.ActiveProfile()
	if p.ID == "" {
		return nil, errors.New("no active EasyTier network")
	}
	c := &coreapi.EasyTierConfig{Enabled: true, ID: p.ID, ProxyName: p.ProxyName, Hostname: p.Hostname, ControlVia: p.ControlVia, TLDDNSZone: p.TLDDNSZone, Forwards: p.Forwards}
	if c.Hostname == "" {
		c.Hostname = defaultHostname()
	}
	secret := m.a.secrets.Get(etSecret(p.ID, p.Web))
	if p.Web {
		if strings.TrimSpace(secret) == "" {
			return nil, errors.New("missing EasyTier configuration token")
		}
		c.ConfigServer = secret
	} else {
		c.NetworkName, c.NetworkSecret = p.NetworkName, secret
		c.IPv4, c.DHCP, c.Peers, c.NativeTUN = p.IPv4, p.DHCP, p.Peers, p.NativeTUN
		c.ProxyNetworks, c.ExitNodes = p.ProxyNetworks, p.ExitNodes
		c.EnableKCP, c.EnableQUIC, c.LatencyFirst = p.EnableKCP, p.EnableQUIC, p.LatencyFirst
	}
	return c, nil
}

// Only explicit network routes and individual peer addresses are accepted.
// A remote peer advertising 0/0 or an arbitrary LAN does not grant itself
// permission to redirect traffic. The user can opt in via Routes.
func meshInput(e config.EasyTier, st coreapi.EasyTierStatus) *enhance.EasyTier {
	if e.Mode != "embedded" && e.Mode != "system" {
		return nil
	}
	out := &enhance.EasyTier{Mode: e.Mode, Priority: e.Priority, MagicDNS: e.MagicDNS, Zone: "et.net"}
	if e.Mode == "system" {
		if st.Source != "system" || st.BackendState != "Running" {
			return nil
		}
		out.Routes = slices.Clone(st.Routes)
	} else {
		p := e.ActiveProfile()
		out.ProxyName, out.JoinSelector = p.ProxyName, p.JoinSelector
		out.Routes = slices.Clone(p.Routes)
		if p.NativeTUN {
			if prefix, err := netip.ParsePrefix(p.IPv4); err == nil {
				out.NativePrefix = prefix.Masked().String()
				out.Routes = append(out.Routes, out.NativePrefix)
			}
		}
		if p.TLDDNSZone != "" {
			out.Zone = p.TLDDNSZone
		}
	}
	if st.Source == e.Mode {
		for _, p := range st.Peers {
			if ip, err := netip.ParseAddr(p.IPv4); err == nil && ip.Is4() && ip.IsGlobalUnicast() {
				out.Routes = append(out.Routes, ip.String()+"/32")
			}
		}
	}
	slices.Sort(out.Routes)
	out.Routes = slices.Compact(out.Routes)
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
		case "embedded":
			st = coreapi.EasyTierStatus{Source: "embedded", BackendState: "Starting"}
			if c := m.a.core.Client(); c != nil && m.a.core.State().Features >= coreapi.FeatureLevel {
				job, cancel := context.WithTimeout(ctx, 3*time.Second)
				got, err := c.EasyTierStatus(job)
				cancel()
				if err == nil && got.Source == "embedded" {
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
