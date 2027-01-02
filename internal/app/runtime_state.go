package app

import (
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
)

// A new process can reuse the socket and PID; a new readiness session can
// reuse the process; even a new full commit can reuse the ready session.
// Local listener repairs deliberately do not advance the last dimension.
type runtimeFence struct {
	client          *coreapi.Client
	session, intent uint64
}

func (a *App) runtimeFence() runtimeFence {
	f := runtimeFence{intent: a.reconcile.intent.Load()}
	if a.core != nil {
		f.client, f.session = a.core.ControlSession()
	}
	return f
}

func (f runtimeFence) current(a *App) bool { return f == a.runtimeFence() }

// A separate persisted route stamp closes the window between a setting
// being saved and the app receiving its callback. A proxy-only edit must
// not cancel TUN repair, nor a refused TUN edit retire Mixed recovery.
type tunFence struct {
	runtimeFence
	epoch, revision uint64
}

func (a *App) routeRevisions() config.RouteRevision {
	if a.settings == nil {
		return config.RouteRevision{}
	}
	return a.settings.RouteRevisions()
}

func (a *App) tunFence() tunFence {
	return tunFence{runtimeFence: a.runtimeFence(), epoch: a.tunEpoch.Load(), revision: a.routeRevisions().Tun}
}

func (f tunFence) current(a *App) bool { return f == a.tunFence() }

// Compute the policy from the owners of the actual state. No parallel set
// of Ready/Tun flags to go stale, and no raw message flows into diagnostics.
// Caller holds applyMu. A paused Apply only bars full configuration writes:
// repairs of a still-confirmed listener remain independently admissible.
type runtimePolicy struct {
	phase      string
	deferApply bool
	checkTun   bool
}

func (a *App) deferApplyLocked(c *coreapi.Client) bool {
	return a.applyRetry != nil || c != nil && a.applyPaused == c
}

func (a *App) runtimePolicyLocked(s AppState, c *coreapi.Client, wantTun bool) runtimePolicy {
	pending := a.applyRetry != nil
	paused := c != nil && a.applyPaused == c
	p := runtimePolicy{deferApply: a.deferApplyLocked(c), checkTun: s.Ready && s.Core.Privileged && wantTun && !pending && a.tunOwner == c && c != nil}
	switch {
	case a.ctx != nil && a.ctx.Err() != nil:
		p.phase = "stopped"
		p.checkTun = false
	case s.Core.Status == coremgr.StatusStarting:
		p.phase = "starting"
	case paused:
		p.phase = "paused"
	case pending && a.applyRetry.id != "":
		p.phase = "awaiting_receipt"
	case pending:
		p.phase = "backoff"
	case a.mixedRetry != nil && a.mixedRetry.client == c || s.Ready && (s.MixedPort == 0 || wantTun && !s.Tun || s.SystemProxyError != "" || s.ConfigError != ""):
		p.phase = "degraded"
	case s.Ready:
		p.phase = "ready"
	case s.Core.Status == coremgr.StatusStopped:
		p.phase = "stopped"
	default:
		p.phase = "offline"
	}
	return p
}
