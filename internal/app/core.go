package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/paths"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/service"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func serviceSupported() bool {
	switch runtime.GOOS {
	case "darwin", "linux", "windows":
		return true
	}
	return false
}

// bootstrap is what a core of the mode starts with.
func (a *App) bootstrap(mode string) coreapi.Bootstrap {
	st := a.settings.Get()
	if mode == "service" {
		// The service picks the core's home and socket; the app talks to
		// the core through the service's socket.
		return coreapi.Bootstrap{Socket: service.Layout(a.slug).Socket, Mode: mode, LogLevel: st.Clash.LogLevel}
	}
	owner := service.CurrentOwner()
	sock, err := paths.CoreSocket(a.slug, owner)
	if err != nil {
		log.Printf("core socket: %v", err)
	}
	b := coreapi.Bootstrap{Home: a.dirs.Core, Socket: sock, Mode: mode, LogLevel: st.Clash.LogLevel}
	if runtime.GOOS == "windows" {
		b.PipeSDDL = fmt.Sprintf("D:PAI(A;OICI;GWGR;;;%s)(A;OICI;GWGR;;;SY)", owner)
	}
	return b
}

// Matching the service protocol alone is insufficient: an upstream or
// pre-rotation SYSTEM service must be replaced with administrator consent.
func compatibleService(st service.Status, key string) bool {
	return st.Revision == service.Revision && st.UpdateKey == key && st.Updates == (key != "")
}

// checkService asks the service how it is and records it.
func (a *App) checkService(ctx context.Context) ServiceState {
	s := ServiceState{Supported: serviceSupported(), Updating: a.svcUpdating.Load()}
	if s.Supported {
		st, err := service.Check(ctx, a.slug)
		switch {
		case err == nil:
			s.Installed, s.Version = true, st.Version
			s.Outdated = !compatibleService(st, service.UpdateKey)
			s.Behind = !s.Outdated && st.Version != Version
		case !errors.Is(err, service.ErrNotInstalled):
			s.Installed, s.Error = true, err.Error()
		}
	}
	a.updateState(func(st *AppState) { st.Service = s })
	return s
}

// launcher chooses how to run the core: through the service when it is
// installed and usable (or required), else as a child process. A service
// of another version, left by an update of the app, runs nothing until the
// user updates it: the core runs without privileges meanwhile, and the
// user is told once.
func (a *App) launcher(ctx context.Context) coremgr.Launcher {
	st := a.settings.Get()
	svc := a.checkService(ctx)
	a.updateServiceQuietly(svc)
	if st.CoreMode != "sidecar" && svc.Usable() {
		return coremgr.ServiceLauncher{Client: service.NewClient(a.slug)}
	}
	if runtime.GOOS == "windows" && st.CoreMode != "sidecar" && svc.Error != "" && ctx.Err() == nil {
		a.notify(Notice{Level: "warning", Message: tr(a, "serviceFallback"), Detail: svc.Error, Action: "repair-service", Page: "settings/network"})
	}
	if st.CoreMode != "sidecar" && svc.Installed && svc.Outdated && !a.inFront() && a.outdatedTold.CompareAndSwap(false, true) {
		// The window offers to update it when it opens; away, a
		// notification says so.
		a.notify(Notice{Level: "warning", Message: tr(a, "serviceOutdated"), Action: "repair-service", Page: "settings/network"})
	}
	return coremgr.Sidecar{Log: a.coreLog}
}

// Manual clicks are interchangeable while a restart is in flight. Acquire
// before spawning so a burst cannot queue a string of later restarts.
func (a *App) requestRestart() {
	if a.core.State().Status == coremgr.StatusStarting {
		return
	}
	a.tryRestart(func() { a.startCoreLocked(a.ctx) })
}

func (a *App) tryRestart(start func()) bool {
	if !a.startMu.TryLock() {
		return false
	}
	go func() {
		defer a.startMu.Unlock()
		start()
	}()
	return true
}

// A settings/service change is not just a click: wait, then re-evaluate
// the launcher against the latest settings instead of dropping the change.
func (a *App) startCore(ctx context.Context) {
	a.startMu.Lock()
	defer a.startMu.Unlock()
	a.startCoreLocked(ctx)
}

func (a *App) startCoreLocked(ctx context.Context) {
	if a.ctx.Err() != nil || ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(a.ctx, cancel)
	defer stop()
	l := a.launcher(ctx)
	err := a.core.Start(ctx, l)
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return
	}
	if err != nil && l.Mode() == "service" {
		a.notify(Notice{Level: "warning", Message: tr(a, "serviceFallback"), Detail: err.Error(), Action: "repair-service", Page: "settings/network"})
		err = a.core.Start(ctx, coremgr.Sidecar{Log: a.coreLog})
	}
	if err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
		a.notifyErr("", tr(a, "coreStartFailed"), err)
	}
}

func (a *App) onCoreState(s coremgr.State) {
	a.updateState(func(st *AppState) {
		st.Core = s
		st.TunAvailable = s.Privileged || st.Service.Usable()
		st.Ready = s.Status == coremgr.StatusRunning
		if !st.Ready {
			st.Tun = false
		}
	})
	if s.Status == coremgr.StatusError || s.Status == coremgr.StatusStopped {
		// Never wait for OS commands under the manager's event lock. A
		// switch with a rejected candidate resumes Running, not Error.
		go a.suspendProxyIfOffline()
	}
	if s.Status == coremgr.StatusError && s.PID != 0 {
		return
	} // rejected config, not a crash
	switch {
	case s.Status == coremgr.StatusError && s.Restarts == 1:
		a.coreSeen.Store(1)
		a.notify(Notice{Level: "error", Message: tr(a, "coreCrashed"), Detail: s.Error})
	case s.Status == coremgr.StatusError && s.Restarts >= 4 && s.Restarts%4 == 0:
		a.coreSeen.Store(int32(s.Restarts))
		a.notify(Notice{Level: "warning", Message: fmt.Sprintf(tr(a, "coreCrashes"), s.Restarts), Detail: s.Error, Important: true})
	case s.Status == coremgr.StatusRunning && a.coreSeen.Load() >= 2:
		a.coreSeen.Store(0)
		a.notify(Notice{Level: "info", Message: tr(a, "coreRecovered")})
	case s.Status == coremgr.StatusError:
		a.coreSeen.Store(int32(s.Restarts))
	}
}

func (a *App) onCoreReady(ctx context.Context, c *coreapi.Client) {
	if err := a.applyTo(ctx, c, false); err != nil && !errors.Is(err, context.Canceled) {
		a.notifyErr("profiles", tr(a, "applyFailed"), err)
	}
}

// inputs gathers what the runtime configuration depends on.
func (a *App) inputs(st config.Settings) profiles.Inputs {
	c := st.Clash
	port := func(p int, on bool) int {
		if on {
			return p
		}
		return 0
	}
	privileged := a.core.State().Privileged
	base := enhance.Base{
		Mode: c.Mode, MixedPort: c.MixedPort,
		SocksPort: port(c.SocksPort, c.SocksEnabled), HTTPPort: port(c.HTTPPort, c.HTTPEnabled),
		RedirPort:  port(c.RedirPort, c.RedirEnabled && runtime.GOOS != "windows"),
		TProxyPort: port(c.TProxyPort, c.TProxyEnabled && runtime.GOOS == "linux"),
		AllowLAN:   c.AllowLAN, IPv6: c.IPv6, LogLevel: c.LogLevel, UnifiedDelay: c.UnifiedDelay,
		TCPConcurrent: c.TCPConcurrent, FindProcessMode: c.FindProcessMode, Interface: c.Interface,
		GeoAutoUpdate: c.GeoAutoUpdate, GeoUpdateInterval: c.GeoUpdateInterval, GeoMirror: c.GeoMirror,
		Tun: enhance.Tun{
			Enable: st.Tun.Enabled && privileged, Stack: st.Tun.Stack, Device: st.Tun.Device,
			DNSMode: func() string {
				if runtime.GOOS == "darwin" && st.Tun.Enabled && privileged {
					return "native"
				}
				return ""
			}(),
			AutoRoute: st.Tun.AutoRoute, StrictRoute: st.Tun.StrictRoute, AutoDetectInterface: st.Tun.AutoDetectInterface,
			AutoRedirect: st.Tun.AutoRedirect && runtime.GOOS == "linux", DNSHijack: st.Tun.DNSHijack, MTU: st.Tun.MTU,
			RouteExcludeAddress: st.Tun.RouteExcludeAddress,
		},
	}
	for _, r := range st.RuleSets {
		base.RuleSets = append(base.RuleSets, enhance.RuleSet{
			ID: r.ID, URL: r.URL, Behavior: r.Behavior, Format: r.Format, Policy: r.Policy, Enabled: r.Enabled,
		})
	}
	base.ProxyChains = chainRules(st.ProxyChains)
	if c.LANAuth.Enabled && c.LANAuth.Username != "" && c.LANAuth.Password != "" {
		base.LANAuth = []string{c.LANAuth.Username + ":" + c.LANAuth.Password}
	}
	if c.Controller.Enabled {
		base.ExternalController = c.Controller.Address
		base.Secret = c.Controller.Secret
		base.CORSOrigins = c.Controller.AllowOrigins
		base.CORSPrivateNetwork = c.Controller.AllowPrivateNetwork
	}
	et, _ := a.effectiveEasyTier(st)
	mesh := a.et.cachedRoutes(et)
	in := profiles.Inputs{Base: base, Builtin: st.BuiltinEnhanced, Tailnet: a.ts.tailnet(st), EasyTier: mesh}
	cur, _ := a.profiles.Current()
	if a.dnsOverride(st, cur.UID) {
		if m, err := yamlx.Parse([]byte(st.DNS.Config)); err == nil {
			in.DNS = m
		}
	}
	return in
}

func chainRules(rules []config.ProxyChain) []enhance.ProxyChain {
	out := make([]enhance.ProxyChain, len(rules))
	for i, r := range rules {
		out[i] = enhance.ProxyChain{Match: r.Match, Through: r.Through, Enabled: r.Enabled, ProfileUID: r.ProfileUID, Replace: r.Replace}
	}
	return out
}

// dnsOverride reports whether the DNS override applies to a profile.
func (a *App) dnsOverride(st config.Settings, uid string) bool {
	if on, ok := st.DNS.Profiles[uid]; ok {
		return on
	}
	return st.DNS.DefaultOverride
}

// applyConfig generates the runtime configuration and applies it.
func (a *App) applyConfig(ctx context.Context) error {
	return a.applyTo(ctx, nil, false)
}

// Only status-driven changes may be elided. A user-requested reload must
// still retry failed providers/downloads even when the YAML is identical.
type appliedRoutes struct {
	tailnet  *enhance.Tailnet
	easyTier *enhance.EasyTier
}

func (a *App) applyTo(ctx context.Context, initial *coreapi.Client, routesOnly bool) (result error) {
	// Resolve new peer names before serializing configuration changes. The
	// watcher refreshes route-only updates. Re-read settings under the lock:
	// a slow lookup must never apply a superseded network or profile.
	if !routesOnly && ctx.Err() == nil && (initial == nil || a.core.Control() == initial) {
		if et, _ := a.effectiveEasyTier(a.settings.Get()); et.Mode == "external" {
			a.et.routesWithDNS(et, ctx)
		}
	}
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	c := a.core.Control()
	if initial != nil && (initial != c || a.core.Client() == c) {
		return nil // superseded, or another apply already configured it
	}
	first := a.core.Client() == nil
	previous := a.snapshot()
	switching, committed := false, false
	defer func() {
		if result == nil || c == nil || a.core.Control() != c {
			return
		}
		// A parse failure on reload leaves the previous configuration alive.
		// A failed listener check after a commit does not.
		if first || committed {
			a.core.Configured(c, result)
		} else if switching {
			// Only a definite pre-commit rejection can resume the old
			// settings. A lost response leaves the listener state unknown.
			var api *coreapi.APIError
			if errors.As(result, &api) && api.Status >= 400 && api.Status < 500 {
				a.mu.Lock()
				a.state.Tun = previous.Tun
				a.mu.Unlock()
				if a.core.Configured(c, nil) {
					a.watchEasyTier(c)
				}
			} else {
				a.core.Configured(c, result)
			}
		}
		a.updateState(func(s *AppState) { s.ConfigError = result.Error() })
	}()
	st := a.settings.Get()
	in := a.inputs(st)
	routes := appliedRoutes{in.Tailnet, in.EasyTier}
	if routesOnly && (first || reflect.DeepEqual(a.lastRoutes, routes) || (in.Base.Tun.Enable && !previous.Tun)) {
		return nil
	}
	if !routesOnly && c != nil {
		// Generate reads the pending profile changes itself.
		q := &a.reapply
		q.Lock()
		if q.timer != nil && q.profile {
			q.timer.Stop()
			q.timer, q.profile = nil, false
		}
		q.Unlock()
	}
	rt, err := a.profiles.Generate(ctx, in)
	if err != nil {
		if errors.Is(err, enhance.ErrMeshConflict) {
			err = fmt.Errorf("%s: %w", locales.EtConflict(), err)
		}
		return err
	}
	data, err := yamlx.Marshal(rt.Core)
	if err != nil {
		return err
	}
	et, _ := a.effectiveEasyTier(st)
	mesh, err := a.et.coreConfig(et)
	if err != nil {
		return err
	}
	req := coreapi.ApplyRequest{Config: string(data), Tailscale: a.ts.coreConfig(st), EasyTier: mesh}
	for _, r := range st.ProxySequences {
		if r.Enabled && r.ProfileUID == rt.ProfileUID {
			req.Sequences = append(req.Sequences, r)
		}
	}
	// OnReady regenerates from the latest settings.
	if c == nil {
		return nil
	}
	profileChanged := previous.ProfileUID != rt.ProfileUID
	if !first && (profileChanged || previous.MixedPort != st.Clash.MixedPort || previous.Tun != in.Base.Tun.Enable) {
		if !a.core.BeginSwitch(c) {
			return context.Canceled
		}
		switching = true
	}
	res, err := a.core.Apply(ctx, c, req)
	if err != nil {
		return err
	}
	committed = true
	// A confirmed mixed listener is usable independently of TUN. Never
	// pretend takeover succeeded, but don't revoke the whole proxy API or
	// silently enable system proxy as a substitute for a missing utun.
	listenerErr := verifyListeners(ctx, c, res, st.Clash.MixedPort, in.Base.Tun.Enable)
	if listenerErr != nil && !errors.Is(listenerErr, errTunUnavailable) {
		return listenerErr
	}
	if first || profileChanged {
		if err := a.restoreSelections(ctx, c, rt.ProfileUID); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	now := time.Now()
	a.mu.Lock()
	if a.core.Control() != c {
		a.mu.Unlock()
		return context.Canceled
	}
	a.runtime = rt
	s := &a.state
	s.ConfigError, s.AppliedAt = errString(listenerErr), now
	s.ProfileUID, s.ProfileName = rt.ProfileUID, rt.ProfileName
	s.MixedPort, s.Tun = st.Clash.MixedPort, in.Base.Tun.Enable && listenerErr == nil
	s.Mode = res.Mode
	if !validMode(s.Mode) {
		s.Mode = st.Clash.Mode // older cores acknowledged the full configuration only
	}
	a.mu.Unlock()
	if !a.core.Configured(c, nil) {
		return context.Canceled
	}
	a.lastRoutes = routes
	if listenerErr != nil {
		a.notify(Notice{Level: "warning", Message: listenerErr.Error(), Page: "settings/network"})
	}
	if first {
		a.ts.coreReady()
	}
	if first || switching {
		a.watchEasyTier(c)
	}
	if first || st.SystemProxy.Enabled {
		if proxyErr := a.applySystemProxy(st); proxyErr != nil {
			a.notify(Notice{Level: "warning", Message: proxyErr.Error(), Page: "settings/network"})
		}
	}
	if first {
		a.applyWebRTC(st)
	}
	notes := map[string]int{}
	for uid, l := range rt.Logs {
		notes[uid] = len(l)
	}
	_ = RuntimeEvent.Broadcast(RuntimeInfo{ProfileUID: rt.ProfileUID, AppliedAt: now, Notes: notes})
	a.main.applied()
	for _, w := range res.Warnings {
		a.notify(Notice{Level: "warning", Message: w, Page: "profiles"})
	}
	if a.tray != nil {
		go a.tray.rebuild()
	}
	return nil
}

func (a *App) watchEasyTier(c *coreapi.Client) {
	if session, owner := a.core.Checks(); session != nil && owner == c {
		go a.et.watch(session, owner)
	}
}

var errTunUnavailable = errors.New("TUN failed to start; the mixed proxy is still listening")

// Ask the listener, not the input YAML: mihomo logs a failed TUN creation
// without returning an error from ApplyConfig. Revision 6 already has /configs.
func verifyListeners(ctx context.Context, c *coreapi.Client, res coreapi.ApplyResponse, port int, tun bool) error {
	if res.MixedPort != port || port <= 0 {
		return fmt.Errorf("core mixed port %d is not listening (actual: %d)", port, res.MixedPort)
	}
	if res.TunEnabled == nil {
		rc, err := c.Configs(ctx)
		if err != nil {
			return fmt.Errorf("check core listeners: %w", err)
		}
		if rc.MixedPort != port {
			return fmt.Errorf("core mixed port changed to %d", rc.MixedPort)
		}
		res.TunEnabled = &rc.Tun.Enable
	}
	if tun && !*res.TunEnabled {
		return errTunUnavailable
	}
	if *res.TunEnabled != tun {
		return fmt.Errorf("core TUN requested=%t, active=%t", tun, *res.TunEnabled)
	}
	return nil
}

// Coalesce bursts without letting a status event swallow a profile edit.
func (a *App) scheduleApply()  { a.queueApply(false) }
func (a *App) scheduleRoutes() { a.queueApply(true) }

func (a *App) queueApply(routesOnly bool) {
	q := &a.reapply
	q.Lock()
	defer q.Unlock()
	q.profile = q.profile || !routesOnly
	if q.timer != nil {
		q.timer.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(300*time.Millisecond, func() {
		q.Lock()
		if q.timer != timer {
			q.Unlock()
			return
		}
		only := !q.profile
		q.timer, q.profile = nil, false
		q.Unlock()
		ctx, cancel := context.WithTimeout(a.ctx, 2*time.Minute)
		defer cancel()
		if err := a.applyTo(ctx, nil, only); err != nil && !errors.Is(err, context.Canceled) {
			if !only && a.rollbackAfter(ctx, err) {
				return
			}
			a.notifyErr("profiles", tr(a, "applyFailed"), err)
		}
	})
	q.timer = timer
}

// restoreSelections selects again what the user selected in the current
// profile's groups.
func (a *App) restoreSelections(ctx context.Context, c *coreapi.Client, uid string) error {
	cur, ok := a.profiles.Current()
	if cur.UID != uid {
		return context.Canceled
	}
	if !ok || len(cur.Selected) == 0 {
		return nil
	}
	proxies, err := c.Proxies(ctx)
	if err != nil {
		return fmt.Errorf("restore selections: %w", err)
	}
	ordered := map[string]bool{}
	for _, r := range a.settings.Get().ProxySequences {
		if r.Enabled && r.ProfileUID == cur.UID {
			ordered[r.Group] = true
		}
	}
	for _, s := range cur.Selected {
		if ordered[s.Name] {
			continue
		}
		g, ok := proxies[s.Name]
		if !ok || g.Type != "Selector" || g.Now == s.Now || !slices.Contains(g.All, s.Now) {
			continue
		}
		if err := c.SelectProxy(ctx, s.Name, s.Now); err != nil {
			return fmt.Errorf("restore selection %q: %w", s.Name, err)
		}
	}
	return nil
}

// runtimeConfig returns the configuration last applied.
func (a *App) runtimeConfig() *profiles.Runtime {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.runtime
}

// pollConnections streams the connections every second, with their speeds.
func (a *App) pollConnections(ctx context.Context, emit func(coreapi.Connections)) error {
	c, err := a.core.Must()
	if err != nil {
		return err
	}
	var speeds speedSampler
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		snap, err := c.Connections(ctx)
		if err != nil {
			return err
		}
		// Accounting uses absolute counters, not UI speed samples.
		speeds.sample(snap.Connections, time.Now(), a.conns.hasForeground())
		emit(snap)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

type speedSampler struct {
	last       time.Time
	prev, next map[string][2]int64
}

func (s *speedSampler) sample(conns []coreapi.Connection, now time.Time, needed bool) {
	if !needed {
		*s = speedSampler{}
		return
	}
	seconds := max(now.Sub(s.last).Seconds(), 0.001)
	s.last = now
	if s.next == nil || (len(s.next) > 1024 && len(conns)*4 < len(s.next)) {
		s.next = make(map[string][2]int64, len(conns))
	} else {
		clear(s.next)
	}
	for i := range conns {
		cn := &conns[i]
		if p, ok := s.prev[cn.ID]; ok {
			cn.UploadSpeed = int64(float64(max(0, cn.Upload-p[0])) / seconds)
			cn.DownloadSpeed = int64(float64(max(0, cn.Download-p[1])) / seconds)
		}
		s.next[cn.ID] = [2]int64{cn.Upload, cn.Download}
	}
	s.prev, s.next = s.next, s.prev
}

// collectUsage counts the traffic of the connections for the statistics,
// from the same snapshots the connections page gets. Being a subscriber
// keeps them coming while the page is not open.
func (a *App) collectUsage() {
	ch, stop := a.conns.subscribeBackground()
	defer stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case snap, ok := <-ch:
			if !ok {
				return
			}
			a.geo.prepare(snap)
			a.usage.Observe(snap)
		}
	}
}

// ---- Logs ----

// logRing keeps the core's recent logs, and streams new ones.
type logRing struct {
	mu   sync.Mutex
	buf  []coreapi.LogEvent
	max  int
	hub  *hub[coreapi.LogEvent]
	head int
}

func newLogRing(n int) *logRing { return &logRing{max: n} }

// follow collects the core's logs at level until the app quits.
func (r *logRing) follow(a *App) {
	r.hub = newHub(func(ctx context.Context, emit func(coreapi.LogEvent)) error {
		level := a.settings.Get().Clash.LogLevel
		if level == "silent" {
			// A level change restarts the hub. No stream (or reconnect loop)
			// is needed while the core is explicitly configured to be silent.
			<-ctx.Done()
			return ctx.Err()
		}
		c, err := a.core.Must()
		if err != nil {
			return err
		}
		return c.StreamLogs(ctx, level, emit)
	})
	ch, stop := r.hub.Subscribe()
	go func() {
		defer stop()
		for {
			select {
			case <-a.ctx.Done():
				return
			case e, ok := <-ch:
				if !ok {
					return
				}
				r.record(e)
			}
		}
	}()
}

func (r *logRing) record(e coreapi.LogEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.max <= 0 {
		return
	}
	if len(r.buf) < r.max {
		r.buf = append(r.buf, e)
		return
	}
	r.buf[r.head] = e
	r.head = (r.head + 1) % r.max
}

func (r *logRing) recent() []coreapi.LogEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Concat(r.buf[r.head:], r.buf[:r.head])
}

func (r *logRing) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf, r.head = nil, 0
}

// ---- Background ----

// background runs the periodic work: automatic delay tests and backups.
func (a *App) background() {
	go a.collectUsage()
	minute := time.NewTicker(time.Minute)
	defer minute.Stop()
	var lastDelay, lastBackup, lastQuota time.Time
	lastBackup = time.Now()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-minute.C:
		}
		if a.proxyLease != nil {
			a.observeSystemProxy(sysproxy.Get)
		}
		if err := a.usage.Flush(); err != nil {
			log.Printf("save the traffic statistics: %v", err)
		}
		st := a.settings.Get()
		if time.Since(lastQuota) >= time.Hour {
			lastQuota = time.Now()
			go a.checkQuotas()
		}
		if st.Latency.AutoCheck && a.snapshot().Ready && time.Since(lastDelay) >= time.Duration(st.Latency.AutoCheckMinutes)*time.Minute {
			lastDelay = time.Now()
			go a.checkCurrentDelays()
		}
		if h := st.Backup.AutoIntervalHours; h > 0 && time.Since(lastBackup) >= time.Duration(h)*time.Hour {
			lastBackup = time.Now()
			go func() {
				if _, err := a.createLocalBackup(); err != nil {
					log.Printf("automatic backup: %v", err)
				}
			}()
		}
	}
}

// checkCurrentDelays tests the delay of the proxies selected in groups.
func (a *App) checkCurrentDelays() {
	p := a.probe()
	if p == nil {
		return
	}
	c := p.client
	st := a.settings.Get()
	ctx, cancel := context.WithTimeout(p.ctx, time.Minute)
	defer cancel()
	proxies, err := c.Proxies(ctx)
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, p := range proxies {
		if ctx.Err() != nil {
			return
		}
		if p.Now == "" || seen[p.Now] {
			continue
		}
		seen[p.Now] = true
		_, _ = c.ProxyDelay(ctx, p.Now, st.Latency.URL, time.Duration(st.Latency.TimeoutMs)*time.Millisecond)
	}
}

// onProfileUpdated reports scheduled updates of profiles.
func (a *App) onProfileUpdated(uid string, err error) {
	p, _ := a.profiles.Get(uid)
	if err != nil {
		a.notify(Notice{Level: "warning", Message: fmt.Sprintf(tr(a, "updateFailed"), p.Name), Detail: err.Error(), Page: "profiles"})
		return
	}
	a.checkQuotas()
}

// onProfilesChanged follows changes of profiles: the page's list, the
// runtime configuration when the current profile changed. Only local edits
// notify the sync scheduler, separately from this asynchronous callback.
func (a *App) onProfilesChanged(uid string, content bool) {
	_ = ProfilesEvent.Broadcast(a.profilesView())
	a.main.refresh()
	if content && a.affectsRuntime(uid) {
		a.scheduleApply()
	}
	if a.tray != nil {
		go a.tray.rebuild()
	}
}

// affectsRuntime reports whether an item takes part in the runtime
// configuration: the current profile, its extensions, the global ones.
func (a *App) affectsRuntime(uid string) bool {
	if uid == "" || uid == profiles.GlobalMerge || uid == profiles.GlobalScript || uid == profiles.GlobalRules {
		return true
	}
	cur, ok := a.profiles.Current()
	if !ok {
		return true
	}
	if cur.UID == uid {
		return true
	}
	for _, k := range profiles.ExtensionKinds {
		if cur.Option.Extension(k) == uid {
			return true
		}
	}
	return false
}
