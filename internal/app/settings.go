package app

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/diag"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/service"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
	"github.com/mygo-clash/mygo-clash/internal/webrtc"
)

// changeSettings saves new settings and does what they change.
func (a *App) changeSettings(ctx context.Context, patch []byte) (config.Settings, error) {
	old, cur, err := a.settings.Patch(patch)
	if err != nil {
		return old, err
	}
	if err := a.settingsChanged(ctx, old, cur); err != nil {
		return a.settings.Get(), err
	}
	return cur, nil
}

// updateSettings changes settings from Go.
func (a *App) updateSettings(ctx context.Context, fn func(*config.Settings)) (config.Settings, error) {
	old, cur, err := a.settings.Update(fn)
	if err != nil {
		return old, err
	}
	if err := a.settingsChanged(ctx, old, cur); err != nil {
		return a.settings.Get(), err
	}
	return cur, nil
}

// settingsChanged applies the differences between two settings: as little
// as needed, a mode switch never reloads the configuration.
func (a *App) settingsChanged(ctx context.Context, old, cur config.Settings) error {
	return a.applySettingsChange(ctx, old, cur, false)
}

func (a *App) applySettingsChange(ctx context.Context, old, cur config.Settings, waitRestart bool) error {
	_ = SettingsEvent.Broadcast(cur)
	a.main.refresh()
	logSwitches(ctx, old, cur)
	if !reflect.DeepEqual(old.WiFiRules, cur.WiFiRules) {
		wifiRulesChanged()
	}
	changed := func(f func(config.Settings) any) bool { return !reflect.DeepEqual(f(old), f(cur)) }
	var errs []error

	if old.Theme != cur.Theme {
		a.applyTheme(cur)
	}
	if old.Language != cur.Language {
		a.applyLocale(cur)
	}

	// The core: how it runs, then what it runs. Check TUN service
	// prerequisites before updating tray expectations or spawning work so an
	// impossible switch never flickers.
	needRestart := old.CoreMode != cur.CoreMode
	epoch := a.tunEpoch.Load()
	if needRestart || old.Tun.Enabled != cur.Tun.Enabled {
		epoch = a.tunEpoch.Add(1)
	}
	// After a failed required launch there may be no client to reconfigure.
	// Re-select the launcher when auto no longer requires the helper; don't
	// leave the old supervisor waiting for a service the user stopped needing.
	if old.Tun.Enabled && !cur.Tun.Enabled && cur.CoreMode == "auto" && a.core != nil && a.core.Control() == nil {
		needRestart = true
	}
	if !reflect.DeepEqual(old.EasyTier, cur.EasyTier) {
		if a.moveEasyTierToService(cur) {
			needRestart = true
		} else if _, blocked := a.effectiveEasyTier(cur); blocked != nil && !needRestart {
			a.notify(*blocked)
		}
	}
	if cur.Tun.Enabled && !old.Tun.Enabled && (a.core == nil || !a.core.State().Privileged) {
		revision := a.settings.TunRevision()
		svc := a.serviceForTun(ctx)
		if !svc.Usable() {
			message, action := tr(a, "tunNeedsService"), "install-tun"
			if svc.Installed && svc.Outdated {
				message, action = tr(a, "serviceOutdated"), "repair-service"
			}
			a.notify(Notice{Level: "warning", Message: message, Action: action, Page: "settings/network"})
			if waitRestart {
				// Only switchTakeover can undo its staged request: its original
				// revision predates even a second edit queued before this probe.
				return errors.New(message)
			}
			// Revert just this request. A Wi-Fi rule or settings patch may also
			// have changed the proxy, mode or WebRTC guard: apply those below.
			_, _, _, revertErr := a.settings.UpdateTakeover(func(s *config.Settings, rev config.RouteRevision) {
				if a.tunEpoch.Load() == epoch && rev.Tun == revision && s.CoreMode == cur.CoreMode && s.Clash.IPv6 == cur.Clash.IPv6 && reflect.DeepEqual(s.Tun, cur.Tun) {
					s.Tun.Enabled = false
				}
			})
			cur.Tun.Enabled = false
			errs = append(errs, revertErr)
			reverted := a.settings.Get()
			_ = SettingsEvent.Broadcast(reverted)
			a.main.refresh()
			if a.panel != nil {
				a.panel.invalidate()
			}
			if a.tray != nil {
				a.tray.expect(reverted)
				go a.tray.rebuild()
			}
			log.Printf("switch: TUN request failed: the service is not usable")
			errs = append(errs, errors.New(message))
		} else {
			needRestart = true // move the core to the service
		}
	}

	sysChange := changed(func(s config.Settings) any { return []any{s.SystemProxy, s.Clash.MixedPort} })
	if sysChange {
		a.sysApplying.Add(1)
		defer func() {
			if a.sysApplying.Add(-1) == 0 && a.tray != nil {
				a.tray.refresh()
			}
		}()
	}
	tunChange := old.Tun.Enabled != cur.Tun.Enabled || needRestart
	if tunChange {
		a.tunApplying.Add(1)
		defer func() {
			if a.tunApplying.Add(-1) == 0 && a.tray != nil {
				a.tray.refresh()
			}
		}()
	}

	// The icon turns as the switch does; the pending counters keep tray
	// refreshes from reverting to stale AppState while applies are in flight.
	if old.SystemProxy.Enabled != cur.SystemProxy.Enabled || old.Tun.Enabled != cur.Tun.Enabled {
		a.tray.expect(cur)
	}
	if a.panel != nil && (old.OLED != cur.OLED || old.SystemProxy.Enabled != cur.SystemProxy.Enabled || old.Tun.Enabled != cur.Tun.Enabled || old.Clash.Mode != cur.Clash.Mode) {
		a.panel.invalidate()
	}
	if changed(func(s config.Settings) any { return s.Hotkeys }) {
		a.registerHotkeys()
	}
	// The menu shows the mode and the switches with their checkmarks.
	if changed(func(s config.Settings) any {
		return []any{s.Language, s.Tray, s.TrayClick, s.Tailscale.Mode, s.Clash.Mode, s.SystemProxy.Enabled, s.Tun.Enabled}
	}) && a.tray != nil {
		go a.tray.rebuild()
	}
	if a.tray != nil {
		a.tray.speed(cur.Tray.ShowSpeed)
	}

	if needRestart && waitRestart {
		// A handoff from the system proxy needs the result of the new
		// service's listener check before it may release the old route.
		if err := a.startCore(ctx); err != nil {
			errs = append(errs, err)
		}
	} else if needRestart {
		if tunChange {
			a.tunApplying.Add(1)
		}
		go func() {
			if tunChange {
				defer func() {
					if a.tunApplying.Add(-1) == 0 && a.tray != nil {
						a.tray.refresh()
					}
				}()
			}
			if err := a.startCore(a.ctx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, errServiceRestartDeferred) {
				log.Printf("settings: core restart: %v", err)
				if !a.stopping() && a.tunEpoch.Load() == epoch && !a.snapshot().Ready {
					a.updateState(func(s *AppState) {
						if !s.Ready && s.ConfigError == "" {
							s.ConfigError = err.Error()
						}
					})
				}
			}
		}()
	} else {
		onlyMode := old.Clash.Mode != cur.Clash.Mode
		structural := changed(func(s config.Settings) any {
			c := s.Clash
			c.Mode = ""
			return []any{c, s.Tun, s.DNS, s.BuiltinEnhanced, s.Tailscale, s.RuleSets, s.ProxyChains, s.ProxySequences, s.EasyTier}
		})
		switch {
		case structural:
			// Sync has already persisted its patch. A deferred core reload
			// must not stop the rest of the local batch (deletes, order and
			// checkpoint). Do not suppress any other side-effect failure.
			if err := a.applyConfig(ctx); err != nil && !(sourceOf(ctx) == "sync" && err == errApplyDeferred) {
				errs = append(errs, err)
			}
		case onlyMode:
			if err := a.patchMode(ctx); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if old.Clash.LogLevel != cur.Clash.LogLevel && a.logs != nil && a.logs.hub != nil {
		a.logs.hub.restart()
	}
	if sysChange {
		// Turning off just the guard must not itself retry a failed takeover.
		before := old.SystemProxy
		before.Guard, before.GuardInterval = cur.SystemProxy.Guard, cur.SystemProxy.GuardInterval
		if !cur.SystemProxy.Guard && before == cur.SystemProxy && old.Clash.MixedPort == cur.Clash.MixedPort {
			a.sysproxyMu.Lock()
			if sp := a.settings.Get().SystemProxy; !sp.Guard {
				a.guard.Stop()
				a.lastSysSpec.guard = false
			}
			a.sysproxyMu.Unlock()
		} else if err := a.applySystemProxy(cur); err != nil {
			errs = append(errs, err)
		}
	}
	if changed(func(s config.Settings) any { return []any{s.WebRTCGuard, s.SystemProxy.Enabled, s.Tun.Enabled} }) {
		a.applyWebRTC(cur)
	}
	if changed(func(s config.Settings) any { return s.Sync }) {
		a.syncer.restart()
		// The core's node forwards the port of word between devices.
		if cur.Tailscale.Mode == "embedded" && changed(func(s config.Settings) any { return autoSync(s.Sync) && s.Sync.Tailnet }) && !needRestart {
			explicit := manualApply(ctx)
			go func() {
				if err := a.applyWithIntent(a.ctx, nil, false, nil, 0, nil, explicit); err != nil {
					log.Printf("apply the configuration for sync: %v", err)
				}
			}()
		}
	}
	if changed(func(s config.Settings) any { return s.Stats }) {
		a.applyStatsOptions(cur)
	}
	if changed(func(s config.Settings) any { return s.Updates }) && a.updates != nil {
		a.updates.schedule()
	}
	if changed(func(s config.Settings) any { return s.Tailscale }) {
		a.ts.settingsChanged(old.Tailscale, cur.Tailscale)
	}
	if old.Agent != cur.Agent {
		a.applyControl(cur)
	}
	if sourceOf(ctx) != "sync" && syncSettingsChanged(old, cur) {
		a.syncer.changed()
	}
	return errors.Join(errs...)
}

func validMode(mode string) bool {
	return mode == "rule" || mode == "global" || mode == "direct"
}

// While offline, the controls edit the mode for the next start. Once ready,
// only the running core can confirm a change, not a successful settings save.
func (s AppState) modeForUI(saved string) string {
	if s.Ready && validMode(s.Mode) {
		return s.Mode
	}
	return saved
}

func (a *App) requestMode(ctx context.Context, mode string) error {
	if !validMode(mode) {
		return errors.New("invalid proxy mode")
	}
	old, cur, err := a.settings.Update(func(s *config.Settings) { s.Clash.Mode = mode })
	if err != nil {
		return err
	}
	if old.Clash.Mode == cur.Clash.Mode {
		// An earlier request may have only reached the settings file.
		return a.patchMode(ctx)
	}
	return a.settingsChanged(ctx, old, cur)
}

// patchMode switches the mode of the running core without a reload.
func (a *App) patchMode(ctx context.Context) error {
	// A concurrent first apply may already have read the previous mode.
	// Wait for that transaction, then converge to the most recent choice.
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	mode := a.settings.Get().Clash.Mode
	a.mu.Lock()
	bare := a.runtime != nil && a.runtime.Bare
	a.mu.Unlock()
	if bare && mode == "global" {
		mode = "rule" // the empty GLOBAL selector would choose DIRECT
	}
	c := a.core.Client()
	if c == nil || a.snapshot().Mode == mode {
		return nil
	}
	observed := mode
	err := c.PatchGeneral(ctx, coreapi.GeneralPatch{Mode: mode})
	if err != nil {
		// A missing response isn't a rejection. Check the same session once;
		// never promote an unconfirmed setting when the read also fails.
		var api *coreapi.APIError
		if ctx.Err() != nil || (errors.As(err, &api) && api.Status >= 400 && api.Status < 500) {
			return err
		}
		check, cancel := context.WithTimeout(ctx, time.Second)
		rc, readErr := c.Configs(check)
		cancel()
		if readErr != nil || !validMode(rc.Mode) {
			return err
		}
		observed = rc.Mode
	}
	confirmed := false
	a.updateState(func(s *AppState) {
		if s.Ready && a.core.Client() == c {
			s.Mode, confirmed = observed, true
		}
	})
	if !confirmed {
		return context.Canceled
	}
	if observed != mode {
		return err
	}
	if a.settings.Get().AutoCloseConnections {
		_ = c.CloseAllConnections(ctx)
	}
	return nil
}

// setMode switches the mode, from the tray, a shortcut or the panel, the
// source.
func (a *App) setMode(source, mode string) {
	if err := a.requestMode(from(context.Background(), source), mode); err != nil {
		a.notifyErr("", tr(a, "modeFailed"), err)
	}
}

// requestSystemProxy applies an explicit switch, including a retry.
func (a *App) requestSystemProxy(ctx context.Context, on bool) (config.Settings, error) {
	old, cur, err := a.settings.RequestSystemProxy(on)
	if err != nil {
		return old, err
	}
	if old.SystemProxy.Enabled == on {
		// A failed OS write left the preference saved. Explicit retries must
		// not depend on another preference change (in either direction).
		return cur, a.applySystemProxyRequest(cur, true)
	}
	return cur, a.settingsChanged(ctx, old, cur)
}

func (a *App) setSystemProxy(source string, on bool) {
	if _, err := a.requestSystemProxy(from(context.Background(), source), on); err != nil {
		a.notifyErr("settings/network", tr(a, "sysproxyFailed"), err)
	}
}

// toggleSystemProxy turns the system proxy on or off, from source.
func (a *App) toggleSystemProxy(source string) {
	if s := a.snapshot(); s.SystemProxyError != "" || (s.Ready && !s.SystemProxy && a.settings.Get().SystemProxy.Enabled) {
		a.setSystemProxy(source, !s.SystemProxy)
		return
	}
	if _, err := a.updateSettings(from(context.Background(), source), func(s *config.Settings) { s.SystemProxy.Enabled = !s.SystemProxy.Enabled }); err != nil {
		a.notifyErr("settings/network", tr(a, "sysproxyFailed"), err)
	}
}

// switchTakeover is the dashboard's exclusive choice, not a general patch.
// Make the new route first. A usable mixed listener alone does not prove
// that TUN came up, nor does saving a proxy preference prove an OS write.
func (a *App) switchTakeover(ctx context.Context, tun bool) (config.Settings, error) {
	a.takeoverMu.Lock()
	defer a.takeoverMu.Unlock()
	if err := ctx.Err(); err != nil {
		return a.settings.Get(), err
	}
	// Start with both routes requested. Only undo a preference introduced
	// here: an ordinary, already pending TUN request retains its retries.
	old, staged, stagedRev, err := a.settings.UpdateTakeover(func(s *config.Settings, _ config.RouteRevision) {
		if tun {
			s.Tun.Enabled = true
		} else {
			s.SystemProxy.Enabled = true
		}
	})
	if err != nil {
		return old, err
	}
	if old.Tun.Enabled != staged.Tun.Enabled || old.SystemProxy.Enabled != staged.SystemProxy.Enabled {
		err = a.applySettingsChange(ctx, old, staged, true)
	} else if !tun {
		err = a.applySystemProxyRequest(staged, true)
	} else if a.retryMissingTun() {
		err = a.retryTunRequest(ctx)
	}
	live := a.snapshot()
	if err == nil {
		switch {
		case ctx.Err() != nil:
			err = ctx.Err()
		case tun && (!live.Ready || !live.Tun):
			err = errTunUnavailable
		case !tun && (!live.Ready || !live.SystemProxy):
			err = errors.New("system proxy takeover not confirmed")
		}
	}
	// Compare and finish under the store lock. A concurrent tray, Wi-Fi
	// or control request wins, even if the switches cycled back. Preserve
	// unrelated settings edits made during service startup or an OS write.
	before, after, _, saveErr := a.settings.UpdateTakeover(func(s *config.Settings, rev config.RouteRevision) {
		ownTun := stagedRev.Tun == rev.Tun && s.CoreMode == staged.CoreMode && s.Tun.Enabled == staged.Tun.Enabled
		ownProxy := stagedRev.Proxy == rev.Proxy && s.SystemProxy.Enabled == staged.SystemProxy.Enabled
		if err == nil {
			if ownTun && ownProxy {
				s.Tun.Enabled, s.SystemProxy.Enabled = tun, !tun
				return
			}
			err = context.Canceled
		}
		// A newer request on one route must not strand our temporary
		// preference (and its queued retries) on the other route.
		if tun && ownTun {
			s.Tun.Enabled = old.Tun.Enabled
		} else if !tun && ownProxy {
			s.SystemProxy.Enabled = old.SystemProxy.Enabled
		}
	})
	if saveErr != nil {
		return before, errors.Join(err, saveErr)
	}
	if before.Tun.Enabled != after.Tun.Enabled || before.SystemProxy.Enabled != after.SystemProxy.Enabled {
		// Reconcile even if the click was cancelled. This also retires late
		// listener/guard retries and reselects a launcher after a failed start.
		err = errors.Join(err, a.applySettingsChange(a.ctx, before, after, true))
	}
	return a.settings.Get(), err
}

// setTun sets TUN on or off, from source.
func (a *App) setTun(source string, on bool) {
	if on && !a.snapshot().TunAvailable {
		a.installServiceForTun()
		return
	}
	if on && a.retryMissingTun() {
		a.notifyErr("settings/network", tr(a, "applyFailed"), a.retryTun(a.ctx))
		return
	}
	_, _ = a.updateSettings(from(context.Background(), source), func(s *config.Settings) { s.Tun.Enabled = on })
}

// A checked preference is not proof that the kernel accepted the routes.
// Explicitly turning takeover back on must retry even if the saved setting
// is already true. Ordinary settings edits must not do that implicitly.
func (a *App) retryMissingTun() bool {
	s := a.snapshot()
	st := a.settings.Get()
	return s.Ready && !s.Tun && st.Tun.Enabled && (s.Core.Privileged || st.CoreMode != "sidecar" && s.Service.Usable())
}

// The service may have returned while the mixed-only fallback is still
// running. Reapplying to that sidecar cannot enable TUN. Serialize an
// explicit retry with the background recovery and recheck who won.
func (a *App) retryTun(ctx context.Context) error {
	a.settings.NoteTunRetry()
	return a.retryTunRequest(ctx)
}

func (a *App) retryTunRequest(ctx context.Context) error {
	a.startMu.Lock()
	defer a.startMu.Unlock()
	if a.snapshot().Tun {
		return nil
	}
	if !a.retryMissingTun() || a.stopping() {
		return context.Canceled
	}
	if !a.core.State().Privileged {
		if err := a.startCoreLocked(ctx); err != nil {
			return err
		}
	} else if err := a.applyConfig(ctx); err != nil {
		return err
	}
	if !a.snapshot().Tun {
		return errTunUnavailable
	}
	return nil
}

// toggleTun turns TUN on or off, from source.
func (a *App) toggleTun(source string) {
	if a.retryMissingTun() {
		a.setTun(source, true)
		return
	}
	on := !a.settings.Get().Tun.Enabled
	if on && !a.snapshot().TunAvailable {
		a.installServiceForTun()
		return
	}
	_, _ = a.updateSettings(from(context.Background(), source), func(s *config.Settings) { s.Tun.Enabled = !s.Tun.Enabled })
}

// installService installs, repairs or updates the service, asking for an
// administrator's authorization, and moves the core to it. With enableTun
// it then turns TUN mode on: turning TUN on without the service installs
// it first, as Clash Verge does.
func (a *App) installService(ctx context.Context, enableTun bool) error {
	if err := a.installAndStartService(ctx); err != nil || !enableTun {
		return err
	}
	if !a.core.State().Privileged || !a.snapshot().Ready {
		return errors.New(tr(a, "tunNeedsService"))
	}
	_, err := a.updateSettings(from(ctx, "service install"), func(s *config.Settings) { s.Tun.Enabled = true })
	return err
}

func (a *App) installAndStartService(ctx context.Context) error {
	a.startMu.Lock()
	defer a.startMu.Unlock()
	if a.ctx.Err() != nil || ctx.Err() != nil {
		return context.Canceled
	}
	err := service.Elevate(ctx, tr(a, "servicePrompt"), "service", "install", "--name", a.slug, "--owner", service.CurrentOwner())
	if err != nil {
		return err
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && !a.checkService(ctx).Usable() {
		time.Sleep(300 * time.Millisecond)
	}
	if !a.checkService(ctx).Usable() {
		return errors.New("the service was installed but did not start")
	}
	return a.startCoreLocked(a.ctx)
}

// installServiceForTun turns TUN on from the tray, the quick panel or a
// hotkey when the service is missing or outdated: the system's
// authorization dialog asks first, and declining it changes nothing.
func (a *App) installServiceForTun() {
	// The UI snapshot can predate launchd/SCM starting the existing helper.
	// Don't ask for elevation if a live probe makes a normal switch possible.
	svc := a.serviceForTun(a.ctx)
	if a.stopping() {
		return
	}
	if svc.Usable() || a.snapshot().Core.Privileged {
		if a.retryMissingTun() {
			a.notifyErr("settings/network", tr(a, "applyFailed"), a.retryTun(from(a.ctx, "service available")))
		} else {
			_, err := a.updateSettings(from(a.ctx, "service available"), func(s *config.Settings) { s.Tun.Enabled = true })
			a.notifyErr("settings/network", tr(a, "applyFailed"), err)
		}
		return
	}
	err := a.installService(context.Background(), true)
	if err != nil && !errors.Is(err, service.ErrCanceled) {
		a.notifyErr("settings/network", tr(a, "serviceFailed"), err)
	}
}

type sysProxySpec struct {
	// Diagnostic only: a change here must not cause another WinINet write.
	omitted       []string
	want          sysproxy.Proxy
	guard         bool
	guardInterval int
}

func sysProxySpecEqual(a, b sysProxySpec) bool {
	return a.want.Enabled == b.want.Enabled &&
		a.want.Host == b.want.Host &&
		a.want.Port == b.want.Port &&
		a.want.PAC == b.want.PAC &&
		slices.Equal(a.want.Bypass, b.want.Bypass)
}

func (a *App) sysproxySet(want sysproxy.Proxy) error {
	if a.setSysProxy != nil {
		return a.setSysProxy(want)
	}
	return a.proxyLease.Set(want)
}

// Reasserting a displaced proxy is not a new takeover. Keep the original
// release point through both guard callbacks and delayed automatic retries.
func (a *App) sysproxyRepair(want sysproxy.Proxy) error {
	if a.setSysProxy != nil {
		return a.setSysProxy(want)
	}
	return a.proxyLease.Repair(want)
}

// restoreProxyOnExit runs under sysproxyMu after stopping the guard. The
// normal async retry is no longer available. Only retry fast failures; a
// slow native call already has its own budget. Never detach a late writer.
func (a *App) restoreProxyOnExit() error {
	a.mu.Lock()
	budget := a.quitDeadline
	a.mu.Unlock()
	ctx := context.Background()
	if !budget.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, budget)
		defer cancel()
	}
	restore := func() error {
		if a.setSysProxy != nil {
			return a.sysproxySet(sysproxy.Proxy{})
		}
		return a.proxyLease.Restore(ctx)
	}
	deadline := time.Now().Add(time.Second)
	err := restore()
	for _, wait := range []time.Duration{100 * time.Millisecond, 200 * time.Millisecond} {
		if ctx.Err() != nil || err == nil || time.Now().Add(wait).After(deadline) {
			break
		}
		time.Sleep(wait)
		if time.Now().After(deadline) {
			break
		}
		err = restore() // re-read lease and OS ownership
	}
	return err
}

func (a *App) isReleased() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.released
}

// suspendProxyIfOffline restores the user's network without changing the
// preference. The next verified listener will reapply it. Recheck after
// acquiring the lock so a late failure event cannot undo a newer session.
func (a *App) suspendProxyIfOffline() {
	a.sysproxyMu.Lock()
	defer a.sysproxyMu.Unlock()
	st := a.snapshot()
	if a.isReleased() || (st.Ready && (a.core == nil || st.MixedPort > 0)) || (!st.SystemProxy && !a.proxyPending && !(a.lastSysApplied && a.lastSysSpec.want.Enabled)) {
		return
	}
	log.Printf("system proxy: suspending while core unavailable (status=%s pid=%d restarts=%d)", st.Core.Status, st.Core.PID, st.Core.Restarts)
	if err := a.disableSystemProxy(); err != nil {
		log.Printf("restore proxy while core is unavailable: %v", err)
	}
}

// Each retry belongs to a specific operation under sysproxyMu. Never let a
// queued restore undo a later enable, or a failed enable resurrect a proxy
// after the user switched it off. Do not retain a stale endpoint or PAC URL.
func (a *App) scheduleProxyRetry(enable bool) {
	if a.proxyRetry != nil || a.ctx == nil || a.ctx.Err() != nil || a.isReleased() || (a.proxyLease == nil && a.setSysProxy == nil) || (enable && a.settings == nil) {
		return
	}
	fence, rev := a.runtimeFence(), a.routeRevisions().Proxy
	a.proxyRetryWait = min(max(time.Second, 2*a.proxyRetryWait), time.Minute)
	a.proxyRetry = a.afterRuntime(workProxy, a.proxyRetryWait, func(timer *runtimeJob) {
		a.sysproxyMu.Lock()
		defer a.sysproxyMu.Unlock()
		if timer != a.proxyRetry || !timer.current() {
			return
		}
		a.proxyRetry = nil
		if a.ctx.Err() != nil || a.isReleased() {
			return
		}
		if !fence.current(a) || rev != a.routeRevisions().Proxy {
			// A stale timer may hand the outstanding lease back to the
			// current owner, but may not write or resurrect its old PAC.
			if enable && a.settings != nil {
				if sp := a.settings.Get().SystemProxy; sp.Enabled && sp.Guard {
					a.scheduleProxyRetry(true)
					return
				}
			}
			if a.proxyPending {
				a.scheduleProxyRetry(false)
			}
			return
		}
		if enable {
			st := a.settings.Get()
			if st.SystemProxy.Enabled && st.SystemProxy.Guard {
				_ = a.applySystemProxyLocked(st, false)
			}
		} else if a.proxyPending {
			_ = a.disableSystemProxy() // records the error and schedules the next attempt
		}
	})
}

func (a *App) stopProxyRetry() {
	if a.proxyRetry != nil {
		a.proxyRetry.Stop()
		a.proxyRetry = nil
	}
	a.proxyRetryWait = 0
}

// Caller holds sysproxyMu. Keep the PAC alive if the OS still points at it.
func (a *App) disableSystemProxy() error {
	a.guard.Stop()
	if a.proxyRetry != nil {
		a.stopProxyRetry()
	}
	if !a.snapshot().SystemProxy && (!a.lastSysApplied || !a.lastSysSpec.want.Enabled) && !a.proxyPending {
		a.pac.Close()
		if a.snapshot().SystemProxyError != "" {
			a.updateState(func(s *AppState) { s.SystemProxyError = "" })
		}
		return nil
	}
	err := a.sysproxySet(sysproxy.Proxy{})
	if err == nil {
		a.pac.Close()
		a.lastSysSpec = sysProxySpec{}
	}
	a.lastSysApplied = err == nil
	a.proxyPending = err != nil
	if err == nil {
		a.stopProxyRetry()
	} else {
		a.scheduleProxyRetry(false)
	}
	a.updateState(func(s *AppState) {
		if err == nil {
			s.SystemProxy = false
		}
		s.SystemProxyError = errString(err)
	})
	return err
}

// observeSystemProxy checks effective routing without reasserting a disabled
// guard. A failed read says nothing about the last confirmed OS value.
func (a *App) observeSystemProxy(read func() (sysproxy.Proxy, error)) {
	if !a.sysproxyMu.TryLock() {
		return
	}
	defer a.sysproxyMu.Unlock()
	if a.isReleased() || !a.lastSysApplied || !a.lastSysSpec.want.Enabled || a.proxyPending {
		return
	}
	owner, rev := a.runtimeFence(), a.routeRevisions().Proxy
	current, err := read()
	if err != nil || !owner.current(a) || rev != a.routeRevisions().Proxy {
		return
	}
	active := a.lastSysSpec.want.Matches(current)
	if a.snapshot().SystemProxy != active {
		log.Printf("system proxy: observed active=%t OS-enabled=%t PAC=%t guard=%t", active, current.Enabled, current.PAC != "", a.lastSysSpec.guard)
		a.updateState(func(s *AppState) { s.SystemProxy = active })
	}
}

// applySystemProxy sets the system's proxy as the settings say, and
// guards it. Calls are serialized and converge to the latest settings.
func (a *App) applySystemProxy(st config.Settings) error {
	return a.applySystemProxyRequest(st, false)
}

func (a *App) applySystemProxyRequest(st config.Settings, explicit bool) error {
	a.sysApplying.Add(1)
	defer func() {
		if a.sysApplying.Add(-1) == 0 && a.tray != nil {
			a.tray.refresh()
		}
	}()
	a.sysproxyMu.Lock()
	defer a.sysproxyMu.Unlock()
	if a.isReleased() {
		return nil
	}
	if a.settings != nil {
		st = a.settings.Get()
	}
	return a.applySystemProxyLocked(st, explicit)
}

// Caller holds sysproxyMu and has refreshed the saved intent.
func (a *App) applySystemProxyLocked(st config.Settings, explicit bool) error {
	sp := st.SystemProxy
	if !sp.Enabled {
		return a.disableSystemProxy()
	}
	// Even an early return (offline or externally displaced) must retire
	// the old watch. Record that it needs restarting if re-enabled.
	if !sp.Guard && a.lastSysSpec.guard {
		a.guard.Stop()
		a.lastSysSpec.guard = false
	}
	if a.core != nil {
		s := a.snapshot()
		if !s.Ready || s.MixedPort <= 0 || a.core.Client() == nil {
			return nil // don't expose a listener before it is confirmed
		}
		// A later preference edit may already have superseded this apply.
		// Until that edit commits, only the verified port is safe to use.
		st.Clash.MixedPort = s.MixedPort
	}
	// A routine profile reload should not take control back from a different
	// client. Explicit clicks and an enabled guard are allowed to do so.
	if !explicit && !sp.Guard && a.lastSysApplied && a.lastSysSpec.want.Enabled && !a.snapshot().SystemProxy {
		return nil
	}
	want := sysproxy.Proxy{Enabled: true, Host: sp.Host, Port: st.Clash.MixedPort}
	if sp.UseDefaultBypass {
		want.Bypass = append(want.Bypass, sysproxy.DefaultBypass...)
	}
	for _, b := range sysproxy.ParseBypass(sp.Bypass) {
		if !slices.Contains(want.Bypass, b) {
			want.Bypass = append(want.Bypass, b)
		}
	}
	var meshCIDRs []string
	var tailnet *enhance.Tailnet
	if a.ts != nil {
		tailnet = a.ts.tailnet(st)
	}
	et, _ := a.effectiveEasyTier(st)
	mesh := a.et.cachedRoutes(et)
	// Independent of the mesh routing decision: a conflict or a temporarily
	// unavailable status snapshot cannot revoke the system client's bypass.
	if st.Tailscale.Mode == "system" && st.Tailscale.Coexist {
		if !slices.Contains(want.Bypass, "*.ts.net") {
			want.Bypass = append(want.Bypass, "*.ts.net")
		}
		meshCIDRs = append(meshCIDRs, enhance.TailnetIPv4, enhance.TailnetIPv6)
	}
	if mesh != nil {
		if _, routes, err := enhance.MeshPrefixes(tailnet, *mesh); err != nil {
			// ApplyMesh reports the actual conflict to the user. Don't
			// bypass an unapproved EasyTier route on an older live config.
			log.Printf("system proxy: skipping conflicting EasyTier routes: %v", err)
		} else {
			meshCIDRs = append(meshCIDRs, routes...)
			if z := "*." + mesh.Zone; mesh.MagicDNS && !slices.Contains(want.Bypass, z) {
				want.Bypass = append(want.Bypass, z)
			}
		}
	}
	var omitted []string
	if !sp.PAC {
		want.Bypass, omitted = sysproxy.AppendNetworkBypass(want.Bypass, meshCIDRs, sp.UseDefaultBypass)
	}
	// A pending restore no longer describes the current operation. The
	// timer callback clears its own pointer first to preserve its backoff.
	if a.proxyRetry != nil {
		a.stopProxyRetry()
	}
	if sp.PAC {
		url, err := a.pac.Serve(sysproxy.RenderPAC(sp.PACScript, sp.Host, st.Clash.MixedPort))
		if err != nil {
			a.guard.Stop()
			a.lastSysSpec.guard = false
			a.updateState(func(s *AppState) { s.SystemProxyError = err.Error() })
			if sp.Guard {
				a.scheduleProxyRetry(true)
			}
			return err
		}
		want.PAC = url
	}
	previousOmissions := a.lastSysSpec.omitted
	spec := sysProxySpec{
		omitted:       omitted,
		want:          want,
		guard:         sp.Guard,
		guardInterval: sp.GuardInterval,
	}
	if !explicit && a.lastSysApplied && a.snapshot().SystemProxy && sysProxySpecEqual(a.lastSysSpec, spec) {
		if a.lastSysSpec.guard != spec.guard || a.lastSysSpec.guardInterval != spec.guardInterval {
			a.watchSystemProxy(spec)
		}
		a.lastSysSpec = spec
		a.warnBypass(previousOmissions, omitted)
		return nil
	}
	a.guard.Stop()
	previous := a.lastSysSpec.want
	var err error
	if !explicit && a.setSysProxy == nil && a.lastSysApplied && want.PAC == "" &&
		want.Matches(previous) && !slices.Equal(previous.Bypass, want.Bypass) {
		err = a.proxyLease.UpdateBypass(previous, want.Bypass)
		if err != nil {
			// Keep the last confirmed spec: a later routine reload must
			// not turn this conflict into an unconditional takeover.
			a.updateState(func(s *AppState) { s.SystemProxyError = err.Error() })
			a.lastSysSpec.guard, a.lastSysSpec.guardInterval = spec.guard, spec.guardInterval
			a.watchSystemProxy(a.lastSysSpec)
			return err
		}
	} else if !explicit && sp.Guard && previous.Enabled {
		err = a.sysproxyRepair(want)
	} else {
		err = a.sysproxySet(want)
	}
	if err != nil && a.snapshot().SystemProxy && a.lastSysSpec.want.Enabled && a.lastSysSpec.want.Port != want.Port {
		// OS rollback can point back at a port the committed core no longer
		// serves. Restore the pre-takeover route instead of leaving a dead port.
		err = errors.Join(err, a.disableSystemProxy())
		a.updateState(func(s *AppState) { s.SystemProxyError = err.Error() })
		if sp.Guard {
			if a.proxyRetry != nil {
				a.stopProxyRetry()
			}
			a.scheduleProxyRetry(true)
		}
		return err
	}
	if err == nil {
		if !sp.PAC {
			a.pac.Close()
		}
		a.lastSysSpec = spec
		a.lastSysApplied = true
	} else {
		a.lastSysApplied = false
	}
	if err == nil {
		a.stopProxyRetry()
		a.proxyPending = false
	} else if a.proxyLease != nil {
		a.proxyPending = true // a partial write may have a pending rollback
	}
	a.updateState(func(s *AppState) {
		if err == nil {
			s.SystemProxy = true
		}
		s.SystemProxyError = errString(err)
	})
	if err != nil {
		log.Printf("system proxy: apply failed (port=%d guard=%t): %v", want.Port, sp.Guard, err)
		if sp.Guard {
			a.scheduleProxyRetry(true)
		}
		return err
	}
	log.Printf("system proxy: applied port=%d PAC=%t guard=%t interval=%ds", want.Port, sp.PAC, sp.Guard, sp.GuardInterval)
	a.warnBypass(previousOmissions, omitted)
	a.watchSystemProxy(spec)
	return nil
}

// Guard holds its write lock here. Never wait on sysproxyMu: Stop takes
// those locks in the opposite order. A saved switch may precede Stop.
func (a *App) repairSystemProxy(want sysproxy.Proxy) error {
	return a.bindProxyRepair()(want)
}

func (a *App) bindProxyRepair() func(sysproxy.Proxy) error {
	fence, revision := a.runtimeFence(), a.routeRevisions().Proxy
	return func(want sysproxy.Proxy) error { return a.repairProxyFor(want, fence, revision) }
}

func (a *App) repairProxyFor(want sysproxy.Proxy, fence runtimeFence, revision uint64) error {
	// A concurrent switch or observation takes precedence over this check.
	if !a.sysproxyMu.TryLock() {
		return context.Canceled
	}
	defer a.sysproxyMu.Unlock()
	if a.isReleased() || (a.ctx != nil && a.ctx.Err() != nil) {
		return context.Canceled
	}
	if a.settings != nil {
		sp := a.settings.Get().SystemProxy
		if !sp.Enabled || !sp.Guard || sp.PAC != (want.PAC != "") || sp.Host != want.Host {
			return context.Canceled
		}
	}
	if a.core != nil {
		s := a.snapshot()
		if !s.Ready || s.MixedPort != want.Port || a.core.Client() == nil {
			return context.Canceled
		}
	}
	if !fence.current(a) || revision != a.routeRevisions().Proxy {
		return context.Canceled
	}
	err := a.sysproxyRepair(want)
	// A native write already in flight cannot be recalled. Its lease is
	// still tracked, but completion must not publish readiness for a newer
	// owner. The serialized successor rechecks the current OS state.
	if !fence.current(a) || revision != a.routeRevisions().Proxy {
		return context.Canceled
	}
	if err != nil {
		log.Printf("system proxy: guard repair failed: %v", err)
	}
	a.updateState(func(s *AppState) {
		s.SystemProxy = err == nil
		s.SystemProxyError = errString(err)
	})
	return err
}

func (a *App) watchSystemProxy(spec sysProxySpec) {
	if spec.guard && a.setSysProxy == nil {
		a.guard.OnRepair = func(current sysproxy.Proxy) {
			a.note(diag.ProxyRepair, nil, spec.want.Port, 0)
			log.Printf("system proxy: guard restored port=%d PAC=%t (previous OS-enabled=%t PAC=%t)", spec.want.Port, spec.want.PAC != "", current.Enabled, current.PAC != "")
		}
		a.guard.OnContention = func() {
			a.note(diag.ProxyContention, nil, spec.want.Port, 0)
			log.Printf("system proxy: repeated external changes; slowing guard repairs while retaining takeover")
			if !a.stopping() && a.settings.Get().SystemProxy.Guard {
				a.notify(Notice{Level: "warning", Message: locales.SettingsGuardContention(), Page: "settings/network"})
			}
		}
		a.guard.OnFail = func(err error) {
			if !errors.Is(err, context.Canceled) {
				a.note(diag.ProxyFailed, err, spec.want.Port, 0)
				a.notify(Notice{Level: "warning", Message: tr(a, "sysproxyFailed"), Detail: err.Error(), Page: "settings/network"})
			}
		}
		a.guard.WatchFenced(spec.want, time.Duration(spec.guardInterval)*time.Second, a.bindProxyRepair)
	} else {
		a.guard.Stop()
	}
}

func (a *App) warnBypass(previous, omitted []string) {
	if len(omitted) == 0 || slices.Equal(previous, omitted) {
		return
	}
	detail := strings.Join(omitted, ", ")
	log.Printf("system proxy: bypass budget exceeded; omitted networks: %s", detail)
	if len(omitted) > 3 {
		detail = strings.Join(omitted[:3], ", ") + " …"
	}
	a.notify(Notice{Level: "warning", Message: tr(a, "bypassLimit"), Detail: detail, Page: "settings/network"})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

type sourceKey struct{}

// from marks ctx with what changes the settings, such as "tray", for the
// log of the switches.
func from(ctx context.Context, source string) context.Context {
	return context.WithValue(ctx, sourceKey{}, source)
}

func sourceOf(ctx context.Context) string {
	if s, _ := ctx.Value(sourceKey{}).(string); s != "" {
		return s
	}
	return "app"
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// logSwitches notes in the app's log when the system proxy, TUN or the mode
// changes and what changed it: the core does not log a TUN that a new
// configuration turns off, nor does the system.
func logSwitches(ctx context.Context, old, cur config.Settings) {
	src := sourceOf(ctx)
	if old.SystemProxy.Enabled != cur.SystemProxy.Enabled {
		log.Printf("switch: system proxy %s (%s)", onOff(cur.SystemProxy.Enabled), src)
	}
	if old.SystemProxy.Guard != cur.SystemProxy.Guard || old.SystemProxy.GuardInterval != cur.SystemProxy.GuardInterval {
		log.Printf("switch: system proxy guard %s (%ds, %s)", onOff(cur.SystemProxy.Guard), cur.SystemProxy.GuardInterval, src)
	}
	if old.Tun.Enabled != cur.Tun.Enabled {
		log.Printf("switch: TUN %s (%s)", onOff(cur.Tun.Enabled), src)
	}
	if old.Clash.Mode != cur.Clash.Mode {
		log.Printf("switch: mode %s → %s (%s)", old.Clash.Mode, cur.Clash.Mode, src)
	}
}

// Only a confirmed, live tunnel can carry default-interface UDP. Keep the
// stricter policy during startup, failed takeovers and recovery, even when
// TUN was requested without a system proxy.
func webrtcHandling(st config.Settings, tunActive bool) webrtc.Handling {
	switch {
	case !st.WebRTCGuard:
		return webrtc.Unset
	case st.Tun.Enabled && st.Tun.AutoRoute && tunActive:
		return webrtc.PublicOnly
	case st.SystemProxy.Enabled || st.Tun.Enabled:
		return webrtc.ProxiedOnly
	}
	return webrtc.Unset
}

// applyWebRTC sets the browsers' WebRTC policy for the settings.
func (a *App) applyWebRTC(st config.Settings) {
	if a.setSysProxy != nil && a.writeWebRTC == nil {
		// A simulated system proxy must never write real browser policies.
		return
	}
	// Serialize with releaseSystem: a late startup callback or settings
	// change must not reinstate browser policy after quit.
	a.sysproxyMu.Lock()
	defer a.sysproxyMu.Unlock()
	if a.isReleased() || a.dirs.Data == "" {
		return
	}
	if a.settings != nil {
		st = a.settings.Get()
	}
	s := a.snapshot()
	h := webrtcHandling(st, s.Ready && s.Tun)
	write := a.writeWebRTC
	if write == nil {
		write = webrtc.Apply
	}
	if err := write(h, filepath.Join(a.dirs.Data, "webrtc-policy.json")); err != nil {
		log.Printf("webrtc policy: %v", err)
		return
	}
	if h != webrtc.Unset {
		log.Printf("webrtc policy: %s", h)
	}
}

// windowBackground is what the main window shows before its page paints.
func windowBackground(st config.Settings) string {
	if st.OLED {
		return "light-dark(#f4f4f5, #000000)"
	}
	return "light-dark(#f4f4f5, #1a1a1d)"
}

func (a *App) applyTheme(st config.Settings) {
	switch st.Theme {
	case "light":
		mygo.Theme.SetSource(mygo.ThemeLight)
	case "dark":
		mygo.Theme.SetSource(mygo.ThemeDark)
	default:
		mygo.Theme.SetSource(mygo.ThemeSystem)
	}
}

// registerHotkeys registers the global shortcuts of the settings.
func (a *App) registerHotkeys() {
	// Serialize on the UI thread. Never wait for native registration with
	// a mutex held that an overlapping settings change or quit would need.
	mygo.RunOnMain(a.registerLatestHotkeys)
}

func (a *App) registerLatestHotkeys() {
	if a.stopping() {
		return
	}
	st := a.settings.Get()
	old := a.hotkeys
	a.hotkeys = nil
	for _, acc := range old {
		mygo.GlobalShortcut.Unregister(acc)
	}
	if !st.Hotkeys.Enabled {
		return
	}
	actions := map[string]func(){
		config.HotkeyToggleWindow:      a.toggleMain,
		config.HotkeyQuickPanel:        func() { a.panel.toggle() },
		config.HotkeyToggleSystemProxy: func() { go a.toggleSystemProxy("hotkey") },
		config.HotkeyToggleTun:         func() { go a.toggleTun("hotkey") },
		config.HotkeyModeRule:          func() { go a.setMode("hotkey", "rule") },
		config.HotkeyModeGlobal:        func() { go a.setMode("hotkey", "global") },
		config.HotkeyModeDirect:        func() { go a.setMode("hotkey", "direct") },
		config.HotkeyLightweight:       a.enterLightweight,
		config.HotkeyReactivate: func() {
			go func() {
				if err := a.applyConfig(context.Background()); err != nil {
					a.notifyErr("profiles", tr(a, "applyFailed"), err)
				}
			}()
		},
	}
	var registered []string
	for action, acc := range st.Hotkeys.Bindings {
		fn, ok := actions[action]
		if !ok || acc == "" {
			continue
		}
		if err := mygo.GlobalShortcut.Register(acc, fn); err != nil {
			a.notify(Notice{Level: "warning", Message: tr(a, "hotkeyFailed") + " " + acc, Detail: err.Error(), Page: "settings/general"})
			continue
		}
		registered = append(registered, acc)
	}
	a.hotkeys = registered
}

// syncable is the part of the settings that syncs between devices:
// everything but what belongs to one device.
func syncable(s config.Settings) map[string]any {
	// Older clients ignore profileUid and would apply a private override
	// to every subscription. Only share explicitly global chain rules.
	var global []config.ProxyChain
	for _, r := range s.ProxyChains {
		if r.ProfileUID == "" {
			r.Replace = false
			global = append(global, r)
		}
	}
	s.ProxyChains = global
	data, _ := json.Marshal(s)
	var m map[string]any
	_ = json.Unmarshal(data, &m)
	// A missing field means “keep the other device's value” in a merge
	// patch. Send an explicit empty list when the last global rule is gone.
	if len(global) == 0 {
		m["proxyChains"] = []any{}
	}
	for _, k := range deviceKeys {
		delete(m, k)
	}
	if t, ok := m["tailscale"].(map[string]any); ok {
		// The device's name and node belong to the device; the profiles'
		// device names are the device's too.
		delete(t, "hostname")
		delete(t, "mode")
		if profiles, ok := t["profiles"].([]any); ok {
			for _, raw := range profiles {
				if p, ok := raw.(map[string]any); ok {
					delete(p, "hostname")
				}
			}
		}
	}
	if c, ok := m["clash"].(map[string]any); ok {
		delete(c, "interface")
		delete(c, "allowLan")
		delete(c, "lanAuth")
		delete(c, "controller")
	}
	if t, ok := m["tun"].(map[string]any); ok {
		delete(t, "enabled")
		delete(t, "device")
	}
	if sp, ok := m["systemProxy"].(map[string]any); ok {
		delete(sp, "enabled")
		delete(sp, "guard")
		delete(sp, "guardInterval")
	}
	return m
}

// Only changes represented in the selected sync categories schedule a run.
func syncSettingsChanged(old, cur config.Settings) bool {
	cats := cur.Sync.Categories
	if slices.Contains(cats, "dns") && !reflect.DeepEqual(old.DNS, cur.DNS) {
		return true
	}
	settings, ts := slices.Contains(cats, "settings"), slices.Contains(cats, "tailscale")
	if !settings && !ts {
		return false
	}
	before, after := syncable(old), syncable(cur)
	if ts && !reflect.DeepEqual(before["tailscale"], after["tailscale"]) {
		return true
	}
	delete(before, "tailscale")
	delete(after, "tailscale")
	return settings && !reflect.DeepEqual(before, after)
}

// deviceKeys are settings of one device, which never sync.
var deviceKeys = []string{"easyTier", "proxySequences", "sync", "coreMode", "silentStart", "hotkeys", "lightweight", "logs", "backup", "dns", "updates", "agent"}
