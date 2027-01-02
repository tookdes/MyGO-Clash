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
	"github.com/mygo-clash/mygo-clash/internal/diag"
	"github.com/mygo-clash/mygo-clash/internal/easynet"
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

// Both launcher selection and supervisor restarts must check the live helper.
func (a *App) serviceStatus(ctx context.Context) (service.Status, error) {
	if a.probeService != nil {
		return a.probeService(ctx, a.slug)
	}
	return service.Check(ctx, a.slug)
}

func (a *App) checkService(ctx context.Context) ServiceState {
	if !serviceSupported() {
		return ServiceState{}
	}
	st, err := a.serviceStatus(ctx)
	return a.recordService(ctx, st, err)
}

func (a *App) recordService(ctx context.Context, st service.Status, err error) ServiceState {
	s := ServiceState{Supported: true, Updating: a.svcUpdating.Load()}
	switch {
	case err == nil:
		s.Installed, s.Version, s.NetLeasePending = true, st.Version, st.NetLeasePending
		s.Outdated = !compatibleService(st, service.UpdateKey)
		s.Behind = !s.Outdated && serviceBehind(st.Version, Version)
	case !errors.Is(err, service.ErrNotInstalled):
		s.Installed, s.Error = true, err.Error()
	}
	if ctx.Err() == nil {
		var previous ServiceState
		a.updateState(func(state *AppState) {
			previous = state.Service
			state.Service = s
			state.TunAvailable = state.Core.Privileged || s.Usable()
		})
		if serviceCode(previous) != serviceCode(s) {
			a.note(serviceCode(s), err, 0, 0)
		}
		if s.NetLeasePending && !previous.NetLeasePending {
			a.note(diag.LeasePartial, nil, 0, 0)
		}
	}
	return s
}

// A lost status reply is not proof the installed helper is gone. macOS
// requires the service for auto+TUN and explicit service mode, including
// cold starts. Other platforms retain their mixed-proxy startup fallback.
type coreLaunchPlan struct {
	primary, fallback      coremgr.Launcher
	keepRunning            bool
	required, serviceReady bool
	recoverTun             bool
	probeError             string
}

// The supervisor retains the launcher across process failures. A preflight
// failure must not send StartCore, nor create an ambiguous process guard.
type checkedServiceLauncher struct {
	coremgr.Launcher
	status func(context.Context) (service.Status, error)
}

func (l checkedServiceLauncher) Start(ctx context.Context, boot coreapi.Bootstrap) (coremgr.Process, error) {
	st, err := l.status(ctx)
	if err != nil {
		return nil, fmt.Errorf("service unavailable: %w", err)
	}
	if !compatibleService(st, service.UpdateKey) {
		return nil, fmt.Errorf("incompatible service revision or update channel (revision %d, need %d)", st.Revision, service.Revision)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return l.Launcher.Start(ctx, boot)
}

func planCoreLaunch(goos, mode string, tun bool, svc ServiceState, current coremgr.State, helper checkedServiceLauncher, sidecar coremgr.Launcher) coreLaunchPlan {
	p := coreLaunchPlan{primary: sidecar}
	if mode == "sidecar" {
		return p
	}
	p.required = goos == "darwin" && (mode == "service" || tun)
	p.serviceReady = svc.Usable()
	p.recoverTun = tun && (p.serviceReady || svc.Error != "" || svc.Updating)
	p.probeError = svc.Error
	if p.required || p.serviceReady {
		p.primary = helper
		if !p.required {
			p.fallback = sidecar
		}
	}
	if !p.serviceReady && current.Status == coremgr.StatusRunning && current.Mode == "service" && current.Privileged && (tun || p.required) {
		p.keepRunning = true
		p.recoverTun = tun
	}
	// During mixed-only fallback, a wake must not pointlessly restart
	// the same sidecar while its service is still unavailable.
	if !p.required && !p.serviceReady && p.recoverTun && current.Status == coremgr.StatusRunning && current.Mode == "sidecar" {
		p.keepRunning = true
	}
	return p
}

func (a *App) launcher(ctx context.Context) coreLaunchPlan {
	return a.launcherFor(ctx, runtime.GOOS)
}

func (a *App) launcherFor(ctx context.Context, goos string) coreLaunchPlan {
	svc := a.checkService(ctx)
	st := a.settings.Get()
	if ctx.Err() == nil {
		a.updateServiceQuietly(svc)
		if st.CoreMode != "sidecar" && svc.Outdated && !a.inFront() && a.outdatedTold.CompareAndSwap(false, true) {
			a.notify(Notice{Level: "warning", Message: tr(a, "serviceOutdated"), Action: "repair-service", Page: "settings/network"})
		}
	}
	helper := checkedServiceLauncher{Launcher: a.coreLauncher("service"), status: func(ctx context.Context) (service.Status, error) {
		info, err := a.serviceStatus(ctx)
		a.recordService(ctx, info, err)
		return info, err
	}}
	return planCoreLaunch(goos, st.CoreMode, st.Tun.Enabled, svc, a.core.State(), helper, a.coreLauncher("sidecar"))
}

func (a *App) coreLauncher(mode string) coremgr.Launcher {
	if a.newLauncher != nil {
		return a.newLauncher(mode)
	}
	if mode == "service" {
		return coremgr.ServiceLauncher{Client: service.NewClient(a.slug)}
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
func (a *App) startCore(ctx context.Context) error {
	a.startMu.Lock()
	defer a.startMu.Unlock()
	return a.startCoreLocked(ctx)
}

var errServiceRestartDeferred = errors.New("service not ready; deferring core restart")

type restartIntent struct {
	mode    string
	tun     bool
	pid     int
	started time.Time
	// Reject a mode change or off/on cycle even if the current
	// preference eventually returns to the same value.
	client   *coreapi.Client
	epoch    uint64
	revision uint64 // saved TUN/route intent, before settingsChanged runs
}

func (want restartIntent) superseded(now restartIntent) bool {
	return now.mode != want.mode || now.tun != want.tun || now.epoch != want.epoch || now.revision != want.revision ||
		(now.client != nil && now.client != want.client) ||
		(want.pid > 0 && now.pid > 0 && now.pid != want.pid) ||
		(!want.started.IsZero() && !now.started.IsZero() && !now.started.Equal(want.started))
}

func (a *App) coreRestartIntent() restartIntent {
	f := a.tunFence()
	st, core := a.settings.Get(), a.core.State()
	return restartIntent{mode: st.CoreMode, tun: st.Tun.Enabled, pid: core.PID, started: core.StartedAt, client: f.client, epoch: f.epoch, revision: f.revision}
}

func (a *App) stopping() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.quitting || a.ctx.Err() != nil
}

func (a *App) startCoreLocked(ctx context.Context) error {
	if err := a.ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(a.ctx, cancel)
	defer stop()
	return a.startWithRecoveryLocked(ctx, a.coreRestartIntent, a.launcher, a.launchCorePlan)
}

// The first probe can block too. Revalidate on both sides of every probe,
// including the first one, before retiring a live process.
func (a *App) startWithRecoveryLocked(ctx context.Context, intent func() restartIntent, plan func(context.Context) coreLaunchPlan, launch func(context.Context, coreLaunchPlan) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.stopCoreRetry != nil {
		a.stopCoreRetry()
		a.stopCoreRetry = nil
	}
	wanted := intent()
	fence := a.runtimeFence()
	p := plan(ctx)
	if ctx.Err() != nil || a.stopping() {
		return context.Canceled
	}
	if wanted.superseded(intent()) || !fence.current(a) {
		// Settings changes that still need a restart enqueue their own
		// request. Never retire a newer or reconfigured instance here.
		return context.Canceled
	}
	err := errServiceRestartDeferred
	if !p.keepRunning {
		err = launch(ctx, p)
	}
	if !(p.required || p.recoverTun) || (!errors.Is(err, errServiceRestartDeferred) && !errors.Is(err, coremgr.ErrServiceStopPending)) {
		return err
	}
	// A mixed-only fallback may itself be a new process. Pin retries to
	// that instance, not the one retired before it started.
	now := intent()
	if now.mode != wanted.mode || now.tun != wanted.tun || now.epoch != wanted.epoch || now.revision != wanted.revision {
		return err
	}
	wanted = now
	retry, cancel := context.WithCancel(a.ctx)
	// Keep a single deferred restart. Its cancellation cannot recall a
	// callback already waiting on startMu, so recheck inside that lock.
	a.stopCoreRetry = cancel
	fence = a.runtimeFence()
	delay := 3 * time.Second
	a.afterRuntime(workRestart, delay, func(j *runtimeJob) {
		a.startMu.Lock()
		defer a.startMu.Unlock()
		if retry.Err() != nil || !j.current() {
			return
		}
		done := a.stopping() || wanted.superseded(intent())
		if !done && !fence.current(a) {
			// The same fallback can be reconfigured while the helper is
			// absent. Hand off a fresh probe, never launch on stale evidence.
			fence = a.runtimeFence()
			j.again(delay)
			return
		}
		if !done {
			next := plan(retry)
			switch {
			case retry.Err() != nil || !j.current() || a.stopping() || wanted.superseded(intent()) || !(next.required || next.recoverTun):
				done = true
			case !fence.current(a):
				fence = a.runtimeFence()
			case next.serviceReady && !next.keepRunning:
				// Don't repeatedly tear down a working fallback on each tick.
				next.fallback = nil
				launchErr := launch(retry, next)
				done = !errors.Is(launchErr, coremgr.ErrServiceStopPending) && !errors.Is(launchErr, errServiceRestartDeferred)
			}
		}
		if done {
			a.stopCoreRetry = nil
			cancel()
			return
		}
		delay = min(delay*2, time.Minute)
		j.again(delay)
	})
	log.Printf("core: privileged service restart deferred: %v", err)
	return err
}

func (a *App) launchCorePlan(ctx context.Context, plan coreLaunchPlan) error {
	err := a.core.Start(ctx, plan.primary)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	if errors.Is(err, coremgr.ErrServiceStopPending) {
		if !plan.required && !plan.recoverTun {
			a.notifyErr("", tr(a, "coreStartFailed"), err)
		}
		return err // an automatic fallback must not issue another stop
	}
	detail := plan.probeError
	if err != nil && plan.fallback != nil {
		detail = err.Error()
		err = a.core.Start(ctx, plan.fallback)
	}
	if err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
		a.notifyErr("", tr(a, "coreStartFailed"), err)
	}
	if err == nil && a.core.State().Mode == "sidecar" {
		if detail != "" {
			a.notify(Notice{Level: "warning", Message: tr(a, "serviceFallback"), Detail: detail, Action: "repair-service", Page: "settings/network"})
		}
		if plan.recoverTun {
			return errServiceRestartDeferred
		}
	}
	// Start confirms process health, not configuration or TUN readiness.
	// A failed listener is retried in place; never turn it into a fallback.
	if err == nil && (plan.required || plan.recoverTun) && a.settings.Get().Tun.Enabled {
		s := a.snapshot()
		if !s.Ready {
			return fmt.Errorf("service core not ready: %s", s.Core.Error)
		}
		if !s.Tun {
			return errTunUnavailable
		}
	}
	return err
}

func (a *App) onCoreState(s coremgr.State) {
	lostTun := false
	a.updateState(func(st *AppState) {
		st.Core = s
		st.TunAvailable = s.Privileged || st.Service.Usable()
		st.Ready = s.Status == coremgr.StatusRunning
		if !st.Ready {
			lostTun = st.Tun
			st.Tun = false
		}
	})
	if s.Status == coremgr.StatusError && s.PID == 0 && s.Restarts > 0 {
		a.note(diag.CoreExit, nil, 0, s.Restarts)
	} else if s.Status == coremgr.StatusRunning {
		a.note(diag.CoreReady, nil, 0, 0)
	}
	if lostTun && a.settings != nil {
		// Never block the manager event lock on OS policy writes. applyWebRTC
		// rereads live state under the same lock as final policy restoration.
		go a.applyWebRTC(a.settings.Get())
	}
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

func (a *App) rollbackRejectedApply(err error) bool {
	var rejected *profileApplyError
	return errors.As(err, &rejected) && a.rollbackFailedProfile(rejected.ctx, rejected.err, rejected.uid, rejected.hash)
}

func (a *App) onCoreReady(ctx context.Context, c *coreapi.Client) {
	if a.et != nil {
		a.et.primeSystem(ctx, c, new(easynet.SystemObserver).Status)
	}
	if err := a.applyTo(ctx, c, false); err != nil && !errors.Is(err, context.Canceled) && !a.rollbackRejectedApply(err) {
		a.notifyErr("profiles", tr(a, "applyFailed"), err)
	}
}

// inputs gathers what the runtime configuration depends on.
func (a *App) inputs(st config.Settings) profiles.Inputs {
	cur, _ := a.profiles.Current()
	return a.inputsFor(st, cur.UID)
}

func (a *App) inputsFor(st config.Settings, uid string) profiles.Inputs {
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
	if a.dnsOverride(st, uid) {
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

// Only local interactions may discard backoff. Keep the default local
// binding ("app"); network and automation callers must carry their source.
func manualApply(ctx context.Context) bool {
	switch sourceOf(ctx) {
	case "app", "window", "tray", "quick panel", "hotkey":
		return true
	}
	return false
}

var errApplyDeferred = errors.New("configuration not applied: automatic retries are delayed or paused")

func (a *App) applyConfig(ctx context.Context) error {
	return a.applyWithIntent(ctx, nil, false, nil, 0, nil, manualApply(ctx))
}

// Only status-driven changes may be elided. A user-requested reload must
// still retry failed providers/downloads even when the YAML is identical.
type appliedRoutes struct {
	tailnet  *enhance.Tailnet
	easyTier *enhance.EasyTier
}

func (a *App) applyTo(ctx context.Context, initial *coreapi.Client, routesOnly bool) error {
	return a.applyAttempt(ctx, initial, routesOnly, nil, 0)
}

func (a *App) applyAttempt(ctx context.Context, initial *coreapi.Client, routesOnly bool, retrySession context.Context, attempt int) error {
	return a.runApply(ctx, initial, routesOnly, retrySession, attempt, nil)
}

func (a *App) runApply(ctx context.Context, initial *coreapi.Client, routesOnly bool, retrySession context.Context, attempt int, retry *applyRecovery) error {
	return a.applyWithIntent(ctx, initial, routesOnly, retrySession, attempt, retry, false)
}

type applyPlan struct {
	initial              *coreapi.Client
	routesOnly, explicit bool
	retrySession         context.Context
	attempt              int
	retry                *applyRecovery
	listener             *tunFence // captured before any unlocked recovery probe
	activation           profiles.Activation
}

func (a *App) primeApplyRoutes(ctx context.Context) {
	if et, _ := a.effectiveEasyTier(a.settings.Get()); et.Mode == "external" {
		a.et.routesWithDNS(et, ctx)
	}
}

func (a *App) applyWithIntent(ctx context.Context, initial *coreapi.Client, routesOnly bool, retrySession context.Context, attempt int, retry *applyRecovery, explicit bool) error {
	// Resolve new peer names before serializing configuration changes. The
	// watcher refreshes route-only updates. Re-read settings under the lock:
	// a slow lookup must never apply a superseded network or profile.
	if retry == nil && !routesOnly && ctx.Err() == nil && (initial == nil || a.core.Control() == initial) {
		a.primeApplyRoutes(ctx)
	}
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	return a.applyLocked(ctx, applyPlan{initial: initial, routesOnly: routesOnly, explicit: explicit, retrySession: retrySession, attempt: attempt, retry: retry})
}

// applyMu includes provisional profile selection and conditional undo, so a
// concurrent apply cannot commit a selection the caller is about to revoke.
func (a *App) applyLocked(ctx context.Context, plan applyPlan) (result error) {
	initial, routesOnly, explicit := plan.initial, plan.routesOnly, plan.explicit
	retrySession, attempt, retry := plan.retrySession, plan.attempt, plan.retry
	if plan.listener != nil && !plan.listener.current(a) {
		return nil
	}
	c := a.core.Control()
	a.refreshApplyEpoch(c)
	a.refreshMixedRetry()
	if ctx.Err() != nil {
		a.retireApplyRetry(retry)
		return ctx.Err()
	}
	if retry != nil && (retry != a.applyRetry || a.stopping()) {
		a.retireApplyRetry(retry)
		return nil
	}
	if initial != nil && (initial != c || a.core.Client() == c) {
		return nil // superseded, or another apply already configured it
	}
	first := a.core.Client() == nil
	previous := a.snapshot()
	// BeginSwitch invalidates the old checks context. A retry must
	// still belong to this exact core before it can touch configuration.
	if retrySession != nil {
		session, owner := a.core.Checks()
		if session != retrySession || retrySession.Err() != nil || owner != c || first || previous.Tun || !previous.Core.Privileged || a.stopping() {
			return nil
		}
	}
	// Automatic callers neither replace a running timer (which will read
	// current settings) nor get a fresh budget after the circuit opens.
	st := a.settings.Get()
	policy := a.runtimePolicyLocked(previous, c, st.Tun.Enabled)
	if !explicit && retry == nil && policy.deferApply {
		if routesOnly || retrySession != nil {
			return nil
		}
		return errApplyDeferred
	}
	if retry != nil || a.applyPaused != c {
		a.retireApplyRetry(retry)
		a.clearApplyPause()
	}
	pending := &applyRecovery{client: c, epoch: a.tunEpoch.Load(), activation: plan.activation}
	if retry != nil {
		pending.id, pending.fingerprint, pending.delay = retry.id, retry.fingerprint, retry.delay
		pending.gate, pending.generation, pending.activation = retry.gate, retry.generation, retry.activation
		pending.conflicts, pending.failures = retry.conflicts, retry.failures
		pending.receiptOnly, pending.bindResumed = retry.receiptOnly, retry.bindResumed
	}
	// The commit itself advances IntentGen. Only a newer saved route or
	// profile invalidates its local finalization, not our own increment.
	superseded := func() bool {
		return !a.profiles.CurrentGeneration(pending.generation) || plan.listener != nil &&
			(plan.listener.epoch != a.tunEpoch.Load() || plan.listener.revision != a.routeRevisions().Tun)
	}
	var failed *profiles.Runtime
	switching, sent, handled := false, false, false
	defer func() {
		if result != nil && (pending.outcome == applyUncertain || pending.outcome == applyCommitted) {
			result = &preserveIntentError{cause: result}
		}
		if result != nil && failed != nil && failed.ProfileUID != "" {
			// A verified parser rejection can outlive the caller's IPC deadline.
			// Keep the exact pending-update token and the app shutdown boundary.
			rollbackCtx := ctx
			if pending.outcome == applyRejected && a.ctx != nil {
				rollbackCtx = a.ctx
			}
			result = &profileApplyError{err: result, ctx: failed.RollbackContext(rollbackCtx), uid: failed.ProfileUID, hash: failed.ContentHash}
		}
		if handled || result == nil || c == nil || a.core.Control() != c {
			return
		}
		if pending.outcome == applyCommitted && superseded() && !a.stopping() {
			// A newer local intent won while this core actually succeeded.
			// Hide the unfinalized listeners without publishing StatusError,
			// burning a failure or reusing this transaction on the next edit.
			a.setMixedCommit(coreapi.ApplyResponse{}, 0)
			a.tunOwner, a.tunState = nil, nil
			a.core.BeginSwitch(c)
			a.scheduleApply()
			return
		}
		if pending.outcome == applyUncertain {
			a.note(diag.ApplyUnknown, result, 0, pending.failures)
		} else if pending.outcome == applyRejected {
			a.note(diag.ApplyRefused, result, 0, pending.failures)
		}
		// A parse failure on reload leaves the previous configuration alive.
		// A failed listener check after a commit does not.
		resumed := first && pending.outcome == applyRejected && a.resumeRejectedLocked(c, retry, result)
		if first && !resumed || pending.outcome == applyCommitted || pending.outcome == applyUncertain {
			a.core.Configured(c, result)
		} else if switching || resumed {
			if !resumed {
				a.mu.Lock()
				a.state.Tun = previous.Tun
				a.mu.Unlock()
			}
			if a.core.Configured(c, nil) {
				a.watchReadySession(c)
				a.applyWebRTC(st)
				a.applyReadyProxy(st)
			}
		}
		a.updateState(func(s *AppState) { s.ConfigError = result.Error() })
		if retry != nil && pending.outcome == applyRejected {
			// The caller returned before this negative receipt arrived. Undo
			// only that provisional selection, not a newer edit or switch.
			if restored, err := a.profiles.UndoActivation(pending.activation); err != nil {
				result = errors.Join(result, err)
			} else if restored {
				if cur, _ := a.profiles.Current(); !resumed || !a.snapshot().Ready || cur.UID != previous.ProfileUID {
					a.scheduleApply()
				}
				return
			}
		}
		if sent && ctx.Err() != nil && (pending.outcome == applyPrepared || pending.outcome == applyRejected) && !first && retry == nil {
			// A canceled foreground operation which never crossed commit is
			// not permission to write the same candidate on a later timer.
			return
		}
		if sent && transientApplyError(result) {
			a.prepareApplyRetry(pending, result, st.Clash.MixedPort)
			a.scheduleApplyRecovery(pending)
		}
	}()
	if retrySession != nil && (!st.Tun.Enabled || st.CoreMode == "sidecar") {
		return nil
	}
	cur, _ := a.profiles.Current()
	in := a.inputsFor(st, cur.UID)
	if a.dnsOverride(st, cur.UID) && in.DNS == nil {
		return errors.New("invalid DNS override; check the DNS configuration")
	}
	routes := appliedRoutes{in.Tailnet, in.EasyTier}
	if routesOnly && (first || reflect.DeepEqual(a.lastRoutes, routes) || (in.Base.Tun.Enable && !previous.Tun)) {
		return nil
	}
	if !routesOnly && c != nil {
		// Generate reads the pending profile changes itself.
		q := &a.reapply
		q.Lock()
		if q.timer != nil && q.profile && (!q.explicit || explicit) {
			q.timer.Stop()
			q.timer, q.profile, q.explicit = nil, false, false
		}
		q.Unlock()
	}
	rt, err := a.profiles.Generate(ctx, in)
	if err != nil {
		if errors.Is(err, profiles.ErrInvalidYAML) {
			failed = rt
		}
		if errors.Is(err, enhance.ErrMeshConflict) {
			err = fmt.Errorf("%s: %w", locales.EtConflict(), err)
		}
		return err
	}
	if retry != nil && pending.generation != rt.Generation {
		// The same YAML in a later generation cannot consume this receipt.
		pending.id, pending.gate, pending.activation = "", "", profiles.Activation{}
	}
	pending.generation = rt.Generation
	if !a.profiles.CurrentGeneration(rt.Generation) || cur.UID != rt.ProfileUID {
		// In particular, do not submit the preceding profile's DNS override.
		a.scheduleApply()
		return context.Canceled
	}
	if err := applyLocalGeoSources(a.dirs.Data, rt.Core); err != nil {
		return err
	}
	data, err := yamlx.Marshal(rt.Core)
	if err != nil {
		return err
	}
	et, _ := a.effectiveEasyTier(st)
	mesh, err := a.et.coreConfig(et, routes)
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
	if ctx.Err() != nil || a.core.Control() != c || !a.profiles.CurrentGeneration(rt.Generation) {
		return context.Canceled
	}
	if plan.listener != nil && !plan.listener.current(a) {
		return nil
	}
	prevRuntime := a.runtimeConfig()
	profileChanged := previous.ProfileUID != rt.ProfileUID || (prevRuntime != nil && prevRuntime.ContentHash != rt.ContentHash)
	if !first && (profileChanged || previous.MixedPort != st.Clash.MixedPort || previous.Tun != in.Base.Tun.Enable) {
		if !a.core.BeginSwitch(c) {
			return context.Canceled
		}
		switching = true
	}
	// A bad local edit may fail before a request exists. Preserve any
	// previous timer or pause until we actually have a replacement.
	a.retireApplyRetry(a.applyRetry)
	a.clearApplyPause()
	sent = true
	res, err := a.sendApplyFor(ctx, req, pending, plan.listener)
	if plan.listener != nil && !plan.listener.current(a) {
		// A saved route change can overtake the last IPC. Do not report
		// ownership of that listener or blame a profile in the new intent.
		err = context.Canceled
	}
	// Even a same-session reload of identical YAML replaces listener
	// ownership. A lost acknowledgement revokes old repair authority too;
	// read-only checks of that outstanding request do not keep advancing it.
	if pending.outcome == applyCommitted {
		a.lastVerified = verifiedApply{}
	}
	if (pending.outcome == applyCommitted || pending.outcome == applyUncertain) && (retry == nil || pending.id != retry.id || pending.gate != retry.gate) {
		a.reconcile.intent.Add(1)
		a.setMixedCommit(coreapi.ApplyResponse{}, 0)
		a.tunOwner, a.tunState = nil, nil
	}
	if err != nil {
		var api *coreapi.APIError
		if pending.outcome == applyRejected && errors.As(err, &api) && api.Status == 400 {
			failed = rt
		}
		return err
	}
	// A caller may cancel while the core is already committed. Finish the
	// bounded verification on the app lifetime, never on a dead RPC.
	ctx, finish := context.WithTimeout(a.ctx, 10*time.Second)
	defer finish()
	if a.core.Control() != c || a.stopping() || superseded() {
		return context.Canceled
	}
	pending.id = ""
	a.setMixedCommit(res, st.Clash.MixedPort)
	// A confirmed mixed listener is usable independently of TUN. Never
	// pretend takeover succeeded, but don't revoke the whole proxy API or
	// silently enable system proxy as a substitute for a missing utun.
	listenerErr := verifyListeners(ctx, c, res, st.Clash.MixedPort, in.Base.Tun.Enable)
	var mixedErr error
	if listenerErr != nil && !errors.Is(listenerErr, errTunUnavailable) {
		if a.mixedPort == 0 || res.MixedError == "" || res.TunEnabled == nil || (*res.TunEnabled && !in.Base.Tun.Enable) {
			return listenerErr
		}
		mixedErr, listenerErr = listenerErr, nil
		if in.Base.Tun.Enable && (!*res.TunEnabled || res.TunState == nil) {
			listenerErr = errTunProbe
		}
	}
	a.tunOwner, a.tunState = c, nil
	if in.Base.Tun.Enable && listenerErr == nil {
		a.tunState = res.TunState
		if a.tunState != nil || a.core.State().GatedApply {
			listenerErr = a.checkLiveTun(res.TunState)
		}
	}
	var selectionErr error
	if first || profileChanged {
		selectionCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		selectionErr = a.restoreSelections(selectionCtx, c, rt)
		cancel()
		if errors.Is(selectionErr, context.Canceled) {
			return selectionErr
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if superseded() || a.core.Control() != c || a.stopping() {
		return context.Canceled
	}
	if err := a.profiles.ConfirmApplied(rt); err != nil {
		// Listener-local failures do not invalidate accepted profile bytes.
		// A disk failure must, however, keep sync publication blocked.
		a.notify(Notice{Level: "warning", Message: tr(a, "applyFailed"), Detail: err.Error(), Page: "profiles"})
	}
	if superseded() {
		return context.Canceled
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
	if mixedErr != nil {
		s.MixedPort, s.ConfigError = 0, mixedErr.Error()
	}
	s.Mode = res.Mode
	if !validMode(s.Mode) {
		s.Mode = st.Clash.Mode // older cores acknowledged the full configuration only
	}
	a.mu.Unlock()
	a.lastVerified = verifiedApply{client: c, id: res.ID, port: st.Clash.MixedPort,
		revision: coreapi.RuleRevision{ConfigHash: res.ConfigHash, AppliedAt: res.AppliedAt}}
	if mixedErr != nil || listenerErr != nil {
		a.note(diag.ApplyPartial, errors.Join(mixedErr, listenerErr), res.MixedPort, 0)
	}
	if mixedErr != nil {
		a.markMixedOffline(c, mixedErr)
		if !a.snapshot().Tun {
			// The new core can repair only the listener. Replaying the full
			// configuration would suspend providers and shed existing traffic.
			handled = true
			return mixedErr
		}
		a.notify(Notice{Level: "warning", Message: mixedErr.Error(), Page: "settings/network"})
	}
	if !a.core.Configured(c, nil) {
		return context.Canceled
	}
	a.lastRoutes = routes
	a.note(diag.ApplyCommitted, nil, res.MixedPort, 0)
	if listenerErr != nil {
		a.note(tunCode(listenerErr), listenerErr, 0, 0)
	}
	if selectionErr != nil {
		a.notify(Notice{Level: "warning", Message: selectionErr.Error(), Page: "profiles"})
		a.retrySelections(c, rt.ProfileUID, now)
	}
	if listenerErr != nil {
		if retrySession == nil {
			a.notify(Notice{Level: "warning", Message: listenerErr.Error(), Page: "settings/network"})
		}
		if st.CoreMode != "sidecar" && a.core.State().Mode == "service" {
			a.retryTunListener(c, attempt)
		}
	}
	if first {
		a.ts.coreReady()
	}
	if first || switching {
		a.watchReadySession(c)
	}
	if rt.Bare && (first || profileChanged) && (st.Tun.Enabled || st.SystemProxy.Enabled) {
		a.notify(Notice{Level: "warning", Message: locales.ChainNoProfile(), Page: "profiles"})
	}
	if first || switching || previous.Tun != a.snapshot().Tun {
		a.applyWebRTC(st)
	}
	if first || switching || st.SystemProxy.Enabled {
		a.applyReadyProxy(st)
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

// The helper can be back before the network interface is ready. Reapply
// configuration to this same ready session, without restarting the process.
// Bound retries so a permanent route conflict cannot cause endless reloads.
func (a *App) retryTunListener(c *coreapi.Client, attempt int) {
	fence := a.tunFence()
	session, owner := a.core.Checks()
	if session == nil || owner != c || fence.client != c || attempt >= 4 {
		return
	}
	a.afterRuntime(workTun, (3*time.Second)<<attempt, func(j *runtimeJob) {
		a.startMu.Lock()
		defer a.startMu.Unlock()
		if !j.current() || session.Err() != nil || !fence.current(a) || !a.sameTun(c, fence.epoch) {
			return
		}
		a.reconcileTunLocked(fence, session, attempt+1)
	})
}

// A missing listener may require full Apply. Retain the original fence
// across service preflight, peer resolution and the last applyMu handoff.
func (a *App) reconcileTunLocked(fence tunFence, session context.Context, attempt int) {
	if a.retryLiveTunLocked(fence, session, attempt) || !fence.current(a) {
		return
	}
	a.primeApplyRoutes(a.ctx)
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if err := a.applyLocked(a.ctx, applyPlan{retrySession: session, attempt: attempt, listener: &fence}); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("TUN: retry failed: %v", err)
	}
}

// During BeginSwitch the client is hidden and proxy changes are deferred.
// On either commit or definite rejection, applySystemProxy re-reads the latest
// preference under sysproxyMu and uses only the confirmed mixed port.
func (a *App) applyReadyProxy(st config.Settings) {
	if err := a.applySystemProxy(st); err != nil {
		a.notify(Notice{Level: "warning", Message: err.Error(), Page: "settings/network"})
	}
}

func (a *App) watchReadySession(c *coreapi.Client) {
	if session, owner := a.core.Checks(); session != nil && owner == c {
		// A rejected switch or local repair can start new checks without
		// replacing the live revision. Transfer budgets, not callbacks.
		a.refreshApplyEpoch(c)
		a.refreshMixedRetry()
		go a.et.watch(session, owner)
		a.watchTun(session, owner)
		a.watchMixed(session, owner)
	}
}

var errTunUnavailable = errors.New("TUN failed to start; the mixed proxy is still listening")

// Ask the listener, not the input YAML: mihomo logs a failed TUN creation
// without returning an error from ApplyConfig. Revision 6 already has /configs.
func verifyListeners(ctx context.Context, c *coreapi.Client, res coreapi.ApplyResponse, port int, tun bool) error {
	if res.MixedError != "" {
		return errors.New(res.MixedError)
	}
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
func (a *App) scheduleApply()  { a.queueApply(false, false) }
func (a *App) scheduleRoutes() { a.queueApply(true, false) }

func (a *App) queueApply(routesOnly, explicit bool) {
	q := &a.reapply
	q.Lock()
	defer q.Unlock()
	q.profile = q.profile || !routesOnly
	q.explicit = q.explicit || explicit
	if q.timer != nil {
		q.timer.Stop()
	}
	fence := a.runtimeFence()
	q.timer = a.afterRuntime(workDebounce, 300*time.Millisecond, func(timer *runtimeJob) {
		ctx, cancel := context.WithTimeout(a.ctx, 2*time.Minute)
		defer cancel()
		q.Lock()
		prime := q.profile && q.timer == timer
		q.Unlock()
		if prime && fence.current(a) {
			a.primeApplyRoutes(ctx)
		}
		// Claim only at the write lock. A simultaneous full Apply may have
		// already consumed this work during generation or peer resolution.
		a.applyMu.Lock()
		q.Lock()
		if q.timer != timer || !timer.current() {
			q.Unlock()
			a.applyMu.Unlock()
			return
		}
		only, manual := !q.profile, q.explicit
		q.timer, q.profile, q.explicit = nil, false, false
		q.Unlock()
		if !fence.current(a) {
			a.queueApply(only, manual)
			a.applyMu.Unlock()
			return
		}
		err := a.applyLocked(ctx, applyPlan{routesOnly: only, explicit: manual})
		a.applyMu.Unlock()
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, errApplyDeferred) {
			if !only && a.rollbackRejectedApply(err) {
				return
			}
			a.notifyErr("profiles", tr(a, "applyFailed"), err)
		}
	})
}

// restoreSelections selects again what the user selected in the current
// profile's groups.
func (a *App) restoreSelections(ctx context.Context, c *coreapi.Client, rt *profiles.Runtime) error {
	uid := rt.ProfileUID
	cur, ok := a.profiles.Current()
	if cur.UID != uid || !a.profiles.CurrentGeneration(rt.Generation) {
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
		if !a.profiles.CurrentGeneration(rt.Generation) || a.core.Control() != c || a.stopping() {
			return context.Canceled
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

// Per-second snapshots only while a consumer needs live speeds. The core's
// aggregate byte counters include connections that ended between polls.
func (a *App) pollConnections(ctx context.Context, emit func(coreapi.Connections)) error {
	c, err := a.core.Must()
	if err != nil {
		return err
	}
	var speeds speedSampler
	for {
		snap, err := c.Connections(ctx)
		if err != nil {
			return err
		}
		// Accounting uses absolute counters, not UI speed samples.
		speeds.sample(snap.Connections, time.Now(), a.conns.hasForeground())
		emit(snap)
		interval, wake := a.conns.nextPoll()
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		case <-time.After(interval):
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
	a.profileChange(uid, content, false)
}

func (a *App) profileChange(uid string, content, explicit bool) {
	_ = ProfilesEvent.Broadcast(a.profilesView())
	a.main.refresh()
	if content && a.affectsRuntime(uid) {
		a.queueApply(false, explicit)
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
