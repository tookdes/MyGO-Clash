package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/tailnet"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

const tsStateLabel = "tailscale/state"

// tailscaleManager connects the app to a tailnet: through the core's
// embedded node, or the installed Tailscale app.
type tailscaleManager struct {
	a   *App
	sys *tailnet.System

	stateMu sync.Mutex // serializes sealed file reads, commits and removal
	states  map[string]savedTailnet
	session *tailnetSession

	mu      sync.Mutex
	status  coreapi.TailscaleStatus
	cancel  context.CancelFunc
	trayKey string // what the tray menu shows
	probeOk bool   // the last status said the control server was reachable
}

// Control is absent on legacy files. Never send a newly saved identity
// to a different coordination server, even on a settings import.
type savedTailnet struct {
	coreapi.TailscaleState
	Control *string `json:"control,omitempty"`
}

// Versions are local to a running core, not a persistent sequence. A
// replaced session cannot commit even if a profile ID is selected again.
type tailnetSession struct {
	owner       *coreapi.Client
	id, control string
	saved       uint64
}

func newTailscaleManager(a *App) *tailscaleManager {
	return &tailscaleManager{
		a: a, sys: tailnet.NewSystem(),
		status: coreapi.TailscaleStatus{Source: "off", Peers: []coreapi.TailscalePeer{}},
		states: map[string]savedTailnet{},
	}
}

// statePath is where a profile's node state lives. The first profile keeps
// the file of earlier versions, tailscale.bin; others are named by their
// id, which is made safe for a file name.
func (m *tailscaleManager) statePath(id string) string {
	if id == "" || id == "default" {
		return filepath.Join(m.a.dirs.Data, "tailscale.bin")
	}
	safe := profileIDClean.ReplaceAllString(id, "-")
	if safe != id || safe == "" {
		sum := sha256.Sum256([]byte(id))
		safe = fmt.Sprintf("%x", sum[:8])
	}
	return filepath.Join(m.a.dirs.Data, "tailscale-"+safe+".bin")
}

var profileIDClean = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

// stateFor returns a profile's saved node state, reading it once.
func (m *tailscaleManager) stateFor(id string) savedTailnet {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	if s, ok := m.states[id]; ok {
		return s
	}
	var s savedTailnet
	data, err := m.a.sealer.ReadFile(m.statePath(id), tsStateLabel)
	if err == nil {
		if json.Unmarshal(data, &s) != nil || (s.NodeID != id && !(s.NodeID == "" && id == "default")) {
			log.Print("tailscale state: invalid or mismatched profile")
			return savedTailnet{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		log.Printf("tailscale state: %v", err)
		return savedTailnet{}
	}
	m.states[id] = s
	return s
}

func (m *tailscaleManager) forgetState(id string) error {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	if err := os.Remove(m.statePath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if m.session != nil && m.session.id == id {
		m.session = nil
	}
	delete(m.states, id)
	return nil
}

var hostnameClean = regexp.MustCompile(`[^a-zA-Z0-9-]+`)

func defaultHostname() string {
	h, _ := os.Hostname()
	h = strings.TrimSuffix(strings.TrimSuffix(h, ".local"), ".lan")
	h = strings.Trim(hostnameClean.ReplaceAllString(h, "-"), "-")
	if h == "" {
		h = "mygo-clash"
	}
	return strings.ToLower(h)
}

// coreConfig is the embedded node's configuration for the core, or nil.
func (m *tailscaleManager) coreConfig(st config.Settings) *coreapi.TailscaleConfig {
	t := st.Tailscale
	if t.Mode != "embedded" {
		return &coreapi.TailscaleConfig{Enabled: false}
	}
	p := t.ActiveProfile()
	host := p.Hostname
	if host == "" {
		host = defaultHostname()
	}
	cfg := &coreapi.TailscaleConfig{
		Enabled: true, NodeID: p.ID, ProxyName: p.ProxyName, Hostname: host, ControlURL: p.Control, Ephemeral: p.Ephemeral,
		AcceptRoutes: p.AcceptRoutes, ExitNode: p.ExitNode, ExitNodeAllowLAN: p.ExitNodeAllowLAN, ControlVia: p.ControlVia,
	}
	if p.ShareProxy {
		cfg.ShareProxyPort = p.ShareProxyPort
		cfg.ShareProxyTarget = "127.0.0.1:" + itoa(st.Clash.MixedPort)
	}
	if target := m.a.nudge.target(); target != "" {
		cfg.SyncPort, cfg.SyncTarget = nudgePort, target
	}
	if saved := m.stateFor(p.ID); saved.Control == nil || *saved.Control == p.Control {
		cfg.State = saved.State
	}
	return cfg
}

// tailnet is how the configuration routes the tailnet, or nil.
func (m *tailscaleManager) tailnet(st config.Settings) *enhance.Tailnet {
	t := st.Tailscale
	m.mu.Lock()
	s := m.status
	m.mu.Unlock()
	switch t.Mode {
	case "embedded":
		p := t.ActiveProfile()
		host := p.Hostname
		if host == "" {
			host = defaultHostname()
		}
		proxy := yamlx.MapOf("type", "tailscale", "hostname", host, "udp", true, "accept-routes", p.AcceptRoutes)
		if p.Control != "" {
			proxy.Set("control-url", p.Control)
		}
		if p.ExitNode != "" {
			proxy.Set("exit-node", p.ExitNode)
			proxy.Set("exit-node-allow-lan-access", p.ExitNodeAllowLAN)
		}
		if p.Ephemeral {
			proxy.Set("ephemeral", true)
		}
		if p.ControlVia != "" {
			proxy.Set("dialer-proxy", p.ControlVia)
		}
		tn := &enhance.Tailnet{Mode: "embedded", ProxyName: p.ProxyName, Proxy: proxy, JoinSelector: p.JoinSelector, MagicDNS: t.MagicDNS}
		m.stateMu.Lock()
		session := m.session
		m.stateMu.Unlock()
		if s.Source == "embedded" && (session == nil || session.id == p.ID && session.control == p.Control) {
			tn.Suffixes = suffixesOf(s)
			if p.RouteSubnets && p.AcceptRoutes {
				tn.Routes = s.Routes
			}
		}
		return tn
	case "system":
		if !t.Coexist || s.Source != "system" || s.BackendState != "Running" {
			return nil
		}
		return &enhance.Tailnet{Mode: "system", Suffixes: suffixesOf(s), Interface: s.Interface, MagicDNS: t.MagicDNS}
	}
	return nil
}

func suffixesOf(s coreapi.TailscaleStatus) []string {
	if suffix, ok := enhance.MeshSuffix(s.MagicDNSSuffix); ok {
		return []string{suffix}
	}
	return nil
}

// routing summarizes what of a status the configuration depends on.
func routing(st config.Settings, s coreapi.TailscaleStatus) string {
	t := st.Tailscale
	s.MagicDNSSuffix, _ = enhance.MeshSuffix(s.MagicDNSSuffix)
	switch t.Mode {
	case "system":
		if t.Coexist && s.Source == "system" && s.BackendState == "Running" {
			return "system|" + s.Interface + "|" + s.MagicDNSSuffix
		}
	case "embedded":
		if s.Source == "embedded" {
			p := t.ActiveProfile()
			if p.AcceptRoutes && p.RouteSubnets && len(s.Routes) > 0 {
				return s.MagicDNSSuffix + "|" + strings.Join(s.Routes, ",")
			}
			return s.MagicDNSSuffix
		}
	}
	return ""
}

// trayKey is what the tray's Tailscale menu shows of a status.
func trayKey(s coreapi.TailscaleStatus) string {
	var b strings.Builder
	b.WriteString(s.BackendState + "|" + s.ExitNodeID)
	if s.Self != nil {
		b.WriteString("|" + strings.Join(s.Self.TailscaleIPs, ","))
	}
	for _, p := range s.Peers {
		if p.ExitNodeOption {
			fmt.Fprintf(&b, "|%s %s %t", p.ID, p.DisplayName(), p.Online)
		}
	}
	return b.String()
}

func (m *tailscaleManager) setStatus(ctx context.Context, s coreapi.TailscaleStatus) {
	st := m.a.settings.Get()
	m.mu.Lock()
	if ctx.Err() != nil || s.Source != st.Tailscale.Mode {
		m.mu.Unlock()
		return
	}
	changed := routing(st, m.status) != routing(st, s)
	m.status = s
	recovered := s.ControlProbe != nil && s.ControlProbe.Reachable && !m.probeOk
	m.probeOk = s.ControlProbe != nil && s.ControlProbe.Reachable
	m.mu.Unlock()
	_ = TailscaleEvent.Broadcast(s)
	m.a.main.refresh()
	menu := trayKey(s)
	m.mu.Lock()
	menuChanged := menu != m.trayKey
	m.trayKey = menu
	m.mu.Unlock()
	if recovered {
		// The control server was out of reach and answers again: an
		// auto-login that failed on that may try once more.
		_ = m.a.secrets.Set(triedKeyName(st.Tailscale.Active), "")
	}
	if changed {
		m.a.scheduleRoutes()
	}
	if (changed || menuChanged) && m.a.tray != nil {
		go m.a.tray.rebuild()
	}
	if m.a.panel != nil {
		m.a.panel.invalidate()
	}
	m.autoLogin(s)
}

func (m *tailscaleManager) persistState() { m.flushState(context.Background()) }

// flushState may also be called during shutdown, before stopping the core.
func (m *tailscaleManager) flushState(ctx context.Context) {
	m.stateMu.Lock()
	session := m.session
	m.stateMu.Unlock()
	m.persistSession(ctx, session, 0)
}

func (m *tailscaleManager) persistSession(parent context.Context, session *tailnetSession, version uint64) {
	m.stateMu.Lock()
	skip := session == nil || session != m.session || version != 0 && version <= session.saved
	m.stateMu.Unlock()
	if skip {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	state, err := session.owner.TailscaleState(ctx)
	if err != nil || ctx.Err() != nil {
		return
	}
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	t := m.a.settings.Get().Tailscale
	if m.a.core.Control() != session.owner || t.Mode != "embedded" || t.Active != session.id || t.ActiveProfile().Control != session.control {
		return
	}
	if err := m.commitStateLocked(session, state); err != nil {
		log.Printf("save the tailscale state: %v", err)
	}
}

func (m *tailscaleManager) commitStateLocked(session *tailnetSession, state coreapi.TailscaleState) error {
	if session != m.session || state.NodeID == "" || state.NodeID != session.id || state.Version <= session.saved {
		return nil
	}
	saved := savedTailnet{TailscaleState: state, Control: &session.control}
	data, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	if err := m.a.sealer.WriteFile(m.statePath(session.id), data, tsStateLabel); err != nil {
		return err
	}
	m.states[session.id] = saved
	session.saved = state.Version
	return nil
}

// coreReady follows the embedded node of a new core.
func (m *tailscaleManager) coreReady() { m.restartWatch() }

func (m *tailscaleManager) settingsChanged(old, cur config.Tailscale) {
	if old.Mode != cur.Mode || old.Active != cur.Active || old.ActiveProfile().Control != cur.ActiveProfile().Control {
		m.restartWatch()
	}
}

// restartWatch follows the node of the mode of the settings.
func (m *tailscaleManager) restartWatch() {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
	}
	ctx, cancel := context.WithCancel(m.a.ctx)
	m.cancel = cancel
	t := m.a.settings.Get().Tailscale
	var session *tailnetSession
	if t.Mode == "embedded" {
		m.status = coreapi.TailscaleStatus{Source: "embedded", BackendState: "Starting", Peers: []coreapi.TailscalePeer{}, UpdatedAt: time.Now()}
		if c := m.a.core.Control(); c != nil {
			session = &tailnetSession{owner: c, id: t.Active, control: t.ActiveProfile().Control}
		}
	}
	m.stateMu.Lock()
	m.session = session
	m.stateMu.Unlock()
	m.mu.Unlock()
	switch t.Mode {
	case "embedded":
		if session != nil {
			go m.watchEmbedded(ctx, session)
		}
	case "system":
		go m.sys.Watch(ctx, 10*time.Second, func(s coreapi.TailscaleStatus) { m.setStatus(ctx, s) })
	default:
		if m.current().Source != "off" {
			m.setStatus(ctx, coreapi.TailscaleStatus{Source: "off", Peers: []coreapi.TailscalePeer{}, UpdatedAt: time.Now()})
		}
	}
}

func (m *tailscaleManager) watchEmbedded(ctx context.Context, session *tailnetSession) {
	c := session.owner
	for ctx.Err() == nil && m.a.core.Control() == c {
		_ = c.WatchTailscale(ctx, func(e coreapi.TailscaleEvent) {
			t := m.a.settings.Get().Tailscale
			if ctx.Err() != nil || m.a.core.Control() != c || t.Active != session.id || t.ActiveProfile().Control != session.control {
				return
			}
			version := e.StateVersion
			if e.Status != nil {
				m.setStatus(ctx, *e.Status)
				version = max(version, e.Status.StateVersion)
			}
			if version > 0 {
				// One reader per watch. Fetch the latest snapshot, not one
				// concurrent RPC and file replacement for every notification.
				m.persistSession(ctx, session, version)
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (m *tailscaleManager) current() coreapi.TailscaleStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// Tailscale is the tailnet page.
type Tailscale struct{ a *App }

// Status returns the tailnet's status: the embedded node's, or the
// installed client's.
func (s Tailscale) Status(ctx context.Context) (coreapi.TailscaleStatus, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return coreapi.TailscaleStatus{}, err
	}
	return s.a.ts.current(), nil
}

// SystemStatus checks the installed Tailscale app, whatever the mode.
func (s Tailscale) SystemStatus(ctx context.Context) coreapi.TailscaleStatus {
	return s.a.ts.sys.Status(ctx)
}

// Login logs the embedded node in: with an auth key, or interactively, in
// which case it returns the URL to open.
func (s Tailscale) Login(ctx context.Context, authKey string) (string, error) {
	c, err := s.a.core.Must()
	if err != nil {
		return "", err
	}
	t := s.a.settings.Get().Tailscale
	profile, control := t.Active, t.ActiveProfile().Control
	current := func() bool {
		cur := s.a.settings.Get().Tailscale
		return cur.Mode == "embedded" && cur.Active == profile && cur.ActiveProfile().Control == control && s.a.core.Control() == c
	}
	if !current() {
		return "", context.Canceled
	}
	if err := c.TailscaleLogin(ctx, coreapi.TailscaleLogin{AuthKey: strings.TrimSpace(authKey)}); err != nil {
		return "", err
	}
	if !current() {
		return "", context.Canceled
	}
	// Explicit login after Forget establishes a new persistence session.
	s.a.ts.stateMu.Lock()
	forgotten := s.a.ts.session == nil
	s.a.ts.stateMu.Unlock()
	if forgotten {
		s.a.ts.restartWatch()
	}
	if authKey != "" {
		key := strings.TrimSpace(authKey)
		// The key starts the node anew; wait for the sign-in to take, so
		// that a key that does not register says so instead of failing in
		// silence while the node waits for a login.
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			st, err := c.TailscaleStatus(ctx)
			if !current() {
				return "", context.Canceled
			}
			if err == nil {
				switch st.BackendState {
				case "Running", "NeedsMachineAuth":
					s.a.ts.flushState(ctx)
					if !current() {
						return "", context.Canceled
					}
					return "", s.a.secrets.Set(authKeyName(profile), key)
				case "NeedsLogin":
					return "", errors.New(tr(s.a, "tsKeyLoginTimeout"))
				}
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(300 * time.Millisecond):
			}
		}
		return "", errors.New(tr(s.a, "tsKeyLoginTimeout"))
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		st, err := c.TailscaleStatus(ctx)
		if !current() {
			return "", context.Canceled
		}
		if err == nil && st.AuthURL != "" {
			s.a.ts.setStatus(ctx, st)
			return st.AuthURL, nil
		}
		if err == nil && st.BackendState == "Running" {
			return "", nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	return "", errors.New(tr(s.a, "tsNoLoginURL"))
}

// Logout logs the embedded node out; forget also deletes its identity, so
// that the next login makes a new device.
func (s Tailscale) Logout(ctx context.Context, forget bool) error {
	c, err := s.a.core.Must()
	if err != nil {
		return err
	}
	profile := s.a.settings.Get().Tailscale.Active
	// Signing out is the user's choice: the shared key must not sign this
	// device in again, whatever the reachability of the control server.
	if k, ok := s.a.sharedAuthKey(); ok {
		_ = s.a.secrets.Set(triedKeyName(profile), k.Key)
		_ = s.a.secrets.Set(signedOutKeyName(profile), k.Key)
	}
	if k := s.a.secrets.Get(authKeyName(profile)); k != "" {
		_ = s.a.secrets.Set(triedKeyName(profile), k)
		_ = s.a.secrets.Set(signedOutKeyName(profile), k)
	}
	if err := c.TailscaleLogout(ctx); err != nil {
		return err
	}
	if forget {
		return s.a.ts.forgetState(profile)
	}
	s.a.ts.persistState()
	return nil
}

// SetExitNode sends traffic to the internet through a peer ("" for none).
func (s Tailscale) SetExitNode(ctx context.Context, target string) error {
	st := s.a.settings.Get()
	switch st.Tailscale.Mode {
	case "embedded":
		_, err := s.a.updateSettings(ctx, func(cs *config.Settings) {
			if p := cs.Tailscale.ActiveProfileRef(); p != nil {
				p.ExitNode = target
			}
		})
		return err
	case "system":
		return s.a.ts.sys.SetPrefs(ctx, coreapi.TailscalePrefs{ExitNode: &target})
	}
	return errors.New(tr(s.a, "tsOff"))
}

// SetPrefs changes the node's preferences.
func (s Tailscale) SetPrefs(ctx context.Context, p coreapi.TailscalePrefs) error {
	st := s.a.settings.Get()
	switch st.Tailscale.Mode {
	case "embedded":
		_, err := s.a.updateSettings(ctx, func(cs *config.Settings) {
			profile := cs.Tailscale.ActiveProfileRef()
			if profile == nil {
				return
			}
			if p.AcceptRoutes != nil {
				profile.AcceptRoutes = *p.AcceptRoutes
			}
			if p.ExitNodeAllowLAN != nil {
				profile.ExitNodeAllowLAN = *p.ExitNodeAllowLAN
			}
			if p.ExitNode != nil {
				profile.ExitNode = *p.ExitNode
			}
		})
		if err != nil {
			return err
		}
		if p.ShieldsUp != nil {
			if c := s.a.core.Client(); c != nil {
				return c.TailscalePrefs(ctx, coreapi.TailscalePrefs{ShieldsUp: p.ShieldsUp})
			}
		}
		return nil
	case "system":
		return s.a.ts.sys.SetPrefs(ctx, p)
	}
	return errors.New(tr(s.a, "tsOff"))
}

// Ping pings a peer.
func (s Tailscale) Ping(ctx context.Context, ip string) (coreapi.TailscalePingResult, error) {
	switch s.a.settings.Get().Tailscale.Mode {
	case "embedded":
		c, err := s.a.core.Must()
		if err != nil {
			return coreapi.TailscalePingResult{}, err
		}
		return c.TailscalePing(ctx, coreapi.TailscalePing{IP: ip})
	case "system":
		return s.a.ts.sys.Ping(ctx, coreapi.TailscalePing{IP: ip})
	}
	return coreapi.TailscalePingResult{}, errors.New(tr(s.a, "tsOff"))
}

// SetRunning connects or disconnects the installed Tailscale app.
func (s Tailscale) SetRunning(ctx context.Context, on bool) error {
	return s.a.ts.sys.SetRunning(ctx, on)
}

// SaveProfile adds a profile, or changes the one with its ID, and makes it
// the active one. An auth key, when given, is kept sealed for the profile;
// clearKey removes the one it had.
func (s Tailscale) SaveProfile(ctx context.Context, p config.TailscaleProfile, authKey string, clearKey bool) (config.TailscaleProfile, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.Control = strings.TrimSpace(p.Control)
	if p.Control != "" {
		u, err := url.Parse(p.Control)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return p, fmt.Errorf("the control server %q is not a URL", p.Control)
		}
	}
	st := s.a.settings.Get()
	old := config.TailscaleProfile{}
	exists := false
	if p.ID != "" {
		for _, v := range st.Tailscale.Profiles {
			if v.ID == p.ID {
				old, exists = v, true
				break
			}
		}
	}
	if !exists {
		p.ID = fmt.Sprintf("%x", secure.RandomBytes(6))
	}
	if old.ID != "" && old.Control != p.Control {
		// Another control server is another node: its saved identity must
		// not go with it.
		if err := s.a.secrets.Set(authKeyName(p.ID), ""); err != nil {
			return p, err
		}
		if err := s.a.ts.forgetState(p.ID); err != nil {
			return p, err
		}
	} else {
		s.a.ts.persistState()
	}
	_, err := s.a.updateSettings(ctx, func(cs *config.Settings) {
		ts := &cs.Tailscale
		if exists {
			for i := range ts.Profiles {
				if ts.Profiles[i].ID == p.ID {
					ts.Profiles[i] = p
					break
				}
			}
		} else {
			ts.Profiles = append(ts.Profiles, p)
		}
		ts.Active = p.ID
		ts.SyncActive()
	})
	if err != nil {
		return p, err
	}
	if clearKey {
		_ = s.a.secrets.Set(authKeyName(p.ID), "")
	}
	if authKey = strings.TrimSpace(authKey); authKey != "" {
		if err := s.a.secrets.Set(authKeyName(p.ID), authKey); err != nil {
			return p, err
		}
		go s.a.ts.loginSaved(p.ID)
	}
	return p, nil
}

// DeleteProfile removes a profile, its state and its auth key. The last
// profile stays: the page always has one to switch to.
func (s Tailscale) DeleteProfile(ctx context.Context, id string) error {
	st := s.a.settings.Get()
	if len(st.Tailscale.Profiles) <= 1 {
		return errors.New("the last Tailscale configuration cannot be deleted")
	}
	if !slices.ContainsFunc(st.Tailscale.Profiles, func(p config.TailscaleProfile) bool { return p.ID == id }) {
		return errors.New("no such Tailscale configuration")
	}
	if st.Tailscale.Active == id {
		s.a.ts.persistState()
	}
	_, err := s.a.updateSettings(ctx, func(cs *config.Settings) {
		ts := &cs.Tailscale
		ts.Profiles = slices.DeleteFunc(ts.Profiles, func(p config.TailscaleProfile) bool { return p.ID == id })
		if ts.Active == id {
			ts.Active = ts.Profiles[0].ID
		}
		ts.SyncActive()
	})
	if err != nil {
		return err
	}
	return errors.Join(s.a.ts.forgetState(id), s.a.secrets.Set(authKeyName(id), ""),
		s.a.secrets.Set(triedKeyName(id), ""), s.a.secrets.Set(signedOutKeyName(id), ""))
}

// SetActiveProfile switches the embedded node to a profile, keeping the
// previous profile's identity for when the user switches back.
func (s Tailscale) SetActiveProfile(ctx context.Context, id string) error {
	st := s.a.settings.Get()
	if st.Tailscale.Active == id {
		return nil
	}
	if !slices.ContainsFunc(st.Tailscale.Profiles, func(p config.TailscaleProfile) bool { return p.ID == id }) {
		return errors.New("no such Tailscale configuration")
	}
	s.a.ts.persistState()
	_, err := s.a.updateSettings(ctx, func(cs *config.Settings) {
		cs.Tailscale.Active = id
		cs.Tailscale.SyncActive()
	})
	return err
}

// ProfileAuthKeySaved reports whether a profile has an auth key kept.
func (s Tailscale) ProfileAuthKeySaved(id string) bool {
	return s.a.secrets.Has(authKeyName(id))
}

// OpenAdmin opens the tailnet's admin console.
func (s Tailscale) OpenAdmin() error {
	u := "https://login.tailscale.com/admin/machines"
	st := s.a.settings.Get()
	if st.Tailscale.Mode == "embedded" {
		if cu := st.Tailscale.ActiveProfile().Control; cu != "" {
			u = cu
		}
	}
	return mygo.Shell.OpenExternal(u)
}

func itoa(n int) string {
	b := []byte{}
	if n == 0 {
		return "0"
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// secretTSAuthKey holds the auth key the user shares through sync, as
// sharedKey says.
const secretTSAuthKey = "tailscale.authKey"

// authKeyName is where a profile's own auth key is kept.
func authKeyName(profile string) string {
	if profile == "" {
		return "tailscale.profileAuthKey"
	}
	return "tailscale.profileAuthKey." + profile
}

// triedKeyName is the auth key a profile has signed in with, or tried to,
// so that it does not again until the way out changes.
func triedKeyName(profile string) string {
	if profile == "" {
		return "tailscale.authKeyTried"
	}
	return "tailscale.authKeyTried." + profile
}

// signedOutKeyName is the auth key a profile signed out with: it must not
// sign the device in again, however reachable the control server becomes.
func signedOutKeyName(profile string) string {
	if profile == "" {
		return "tailscale.authKeySignedOut"
	}
	return "tailscale.authKeySignedOut." + profile
}

// sharedKey is an auth key that sync carries to the user's other devices,
// each of which signs in with it as a device of its own.
type sharedKey struct {
	Key     string `json:"key"`
	Updated int64  `json:"updated"` // when it was set, for sync to tell the newer
}

func (a *App) sharedAuthKey() (sharedKey, bool) {
	var k sharedKey
	if json.Unmarshal([]byte(a.secrets.Get(secretTSAuthKey)), &k) != nil || k.Key == "" {
		return sharedKey{}, false
	}
	return k, true
}

// autoLogin signs the embedded node in with the shared auth key, once for
// each key, when it needs to sign in: a new device that sync has reached.
// A try whose way out was broken, such as an unreachable control server,
// is retried once that changes.
func (m *tailscaleManager) autoLogin(s coreapi.TailscaleStatus) {
	if s.Source != "embedded" || s.BackendState != "NeedsLogin" {
		return
	}
	t := m.a.settings.Get().Tailscale
	if t.Mode != "embedded" {
		return
	}
	profile, control := t.Active, t.ActiveProfile().Control
	key := m.a.secrets.Get(authKeyName(profile))
	if key == "" {
		// A shared key belongs to the control server it came from; a
		// Headscale profile only uses its own.
		if control == "" {
			if shared, ok := m.a.sharedAuthKey(); ok {
				key = shared.Key
			}
		}
	}
	if key == "" {
		return
	}
	// Once for each key, whatever restarts come between: not again after a
	// failure, nor after the user signed out.
	m.mu.Lock()
	tried := m.a.secrets.Get(triedKeyName(profile)) == key || m.a.secrets.Get(signedOutKeyName(profile)) == key
	if !tried {
		_ = m.a.secrets.Set(triedKeyName(profile), key)
	}
	m.mu.Unlock()
	if tried {
		return
	}
	go func() {
		cur := m.a.settings.Get().Tailscale
		if cur.Active != profile || cur.ActiveProfile().Control != control || cur.Mode != "embedded" {
			return
		}
		_, err := Tailscale{m.a}.Login(m.a.ctx, key)
		m.a.notifyErr("tailscale", tr(m.a, "tsKeyLoginFailed"), err)
	}()
}

// loginSaved signs the active profile in with the auth key its editor
// saved, once the node of that profile is up and waiting for one.
func (m *tailscaleManager) loginSaved(id string) {
	key := m.a.secrets.Get(authKeyName(id))
	if key == "" {
		return
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if cur := m.a.settings.Get().Tailscale; cur.Active != id || cur.Mode != "embedded" || m.a.secrets.Get(authKeyName(id)) != key {
			return
		}
		s := m.current()
		switch s.BackendState {
		case "Running", "NeedsMachineAuth":
			return
		case "NeedsLogin":
			_ = m.a.secrets.Set(triedKeyName(id), key)
			_, err := Tailscale{m.a}.Login(m.a.ctx, key)
			m.a.notifyErr("tailscale", tr(m.a, "tsKeyLoginFailed"), err)
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// ShareAuthKey keeps an auth key to share with the user's other devices
// through sync (end to end encrypted, when the sync is), where it signs
// them in. The key is not used here: Login does.
func (s Tailscale) ShareAuthKey(ctx context.Context, authKey string) error {
	authKey = strings.TrimSpace(authKey)
	if authKey == "" {
		return errors.New("no auth key")
	}
	data, _ := json.Marshal(sharedKey{Key: authKey, Updated: time.Now().Unix()})
	if err := s.a.secrets.Set(secretTSAuthKey, string(data)); err != nil {
		return err
	}
	s.a.syncer.categoryChanged("tailscale")
	return nil
}

// StopSharingAuthKey forgets the shared auth key here, and from the
// server at the next sync.
func (s Tailscale) StopSharingAuthKey(ctx context.Context) error {
	if err := s.a.secrets.Set(secretTSAuthKey, ""); err != nil {
		return err
	}
	s.a.syncer.categoryChanged("tailscale")
	return nil
}

// AuthKeyShared reports whether an auth key is shared through sync.
func (s Tailscale) AuthKeyShared() bool {
	_, ok := s.a.sharedAuthKey()
	return ok
}
