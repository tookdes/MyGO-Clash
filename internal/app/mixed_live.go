package app

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/diag"
)

// mixedOutage never retains credentials or YAML. A failed local listener
// belongs to one committed configuration, not the next profile to load.
// It may coexist with a healthy TUN and an unrelated pending profile edit.
type mixedOutage struct {
	owner   runtimeFence
	client  *coreapi.Client
	id      string
	port    int
	delay   time.Duration
	timer   runtimeTimer
	message string
}

// Do not turn one slow accept after sleep into a disruption. Old services
// don't advertise this capability, so no probe is sent to an unverified port.
func (a *App) watchMixed(session context.Context, c *coreapi.Client) {
	const interval = 30 * time.Second
	a.afterRuntime(workCheckMixed, interval, func(j *runtimeJob) {
		if session.Err() != nil {
			return
		}
		defer func() {
			if session.Err() == nil {
				j.again(interval)
			}
		}()
		if !a.applyMu.TryLock() {
			return
		}
		fence := a.runtimeFence()
		id, port := a.mixedID, a.snapshot().MixedPort
		a.applyMu.Unlock()
		if id == "" || port <= 0 || !j.current() || session.Err() != nil || coreapi.ProbeMixed(session, port) == nil {
			return
		}
		select {
		case <-session.Done():
			return
		case <-a.ctx.Done():
			return
		case <-time.After(time.Second):
		}
		if j.current() && fence.current(a) && coreapi.ProbeMixed(session, port) != nil {
			a.repairMixedFor(session, c, id, fence)
		}
	})
}

func (a *App) repairMixed(session context.Context, c *coreapi.Client, id string) {
	a.repairMixedFor(session, c, id, a.runtimeFence())
}

func (a *App) repairMixedFor(session context.Context, c *coreapi.Client, id string, fence runtimeFence) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	a.refreshMixedRetry()
	if !fence.current(a) || session.Err() != nil || a.core.Client() != c || a.mixedID != id || id == "" || a.mixedRetry != nil || a.stopping() {
		return
	}
	ctx, cancel := context.WithTimeout(session, 7*time.Second)
	defer cancel()
	err := c.RepairMixed(ctx, id)
	var api *coreapi.APIError
	// Lost IPC alone is not proof that the proxy is gone. A lost reply
	// after a failed repair can be reconciled against the same receipt.
	if err == nil || session.Err() != nil || a.core.Client() != c {
		return
	}
	if !errors.As(err, &api) || api.Status != http.StatusServiceUnavailable {
		if a.mixedPort == 0 {
			return
		}
		res, ok := a.mixedReceipt(session, c, id)
		if !ok || res.MixedError == "" {
			return
		}
		err = errors.New(res.MixedError)
	}
	if a.mixedPort > 0 {
		a.markMixedOffline(c, err)
		return
	}
	// Older helpers remove both listeners and cannot repair a failed ID.
	if a.core.Configured(c, err) {
		a.updateState(func(s *AppState) { s.ConfigError = err.Error() })
		if a.applyRetry == nil {
			a.scheduleApplyRecovery(&applyRecovery{client: c, epoch: a.tunEpoch.Load()})
		}
	}
}

// All operations below hold applyMu. A new commit supersedes even a timer
// which has already fired and is queued on that lock.
func (a *App) setMixedCommit(res coreapi.ApplyResponse, want int) {
	if p := a.mixedRetry; p != nil {
		p.timer.Stop()
		a.mixedRetry = nil
	}
	a.mixedID, a.mixedPort = "", 0
	if res.ID != "" && want > 0 && res.MixedRepairPort == want {
		a.mixedID, a.mixedPort = res.ID, want
	} else if res.MixedChecked && res.MixedError == "" {
		a.mixedID = res.ID
	}
}

// A session change can preserve the listener, but a new process or
// intent cannot inherit a stale outage. Called only under applyMu.
func (a *App) refreshMixedRetry() {
	p := a.mixedRetry
	if p == nil {
		return
	}
	owner := a.runtimeFence()
	if p.client != owner.client || p.owner.intent != owner.intent || p.id != a.mixedID || p.port != a.mixedPort || a.stopping() {
		p.timer.Stop()
		a.mixedRetry = nil
	} else if p.owner != owner {
		a.armMixedRepair(p, remainingRuntimeWait(p.timer, p.delay))
	}
}

func (a *App) markMixedOffline(c *coreapi.Client, cause error) {
	a.refreshMixedRetry()
	if a.stopping() || a.core.Control() != c || a.mixedRetry != nil {
		return
	}
	p := &mixedOutage{client: c, id: a.mixedID, port: a.mixedPort, message: cause.Error()}
	a.mixedRetry = p
	a.note(diag.MixedOffline, cause, p.port, 0)
	a.updateState(func(s *AppState) { s.MixedPort, s.ConfigError = 0, p.message })
	// A working TUN is usable without a mixed listener. Do not cancel its
	// health checks or weaken the policy for the whole session.
	if !a.snapshot().Tun {
		a.core.Configured(c, cause)
	}
	a.suspendProxyIfOffline()
	a.scheduleMixedRepair(p)
}

func (a *App) scheduleMixedRepair(p *mixedOutage) {
	p.delay = min(2*time.Minute, max(3*time.Second, 2*p.delay))
	a.armMixedRepair(p, p.delay)
}

func (a *App) armMixedRepair(p *mixedOutage, wait time.Duration) {
	p.owner = a.runtimeFence()
	p.timer = a.afterRuntime(workMixed, wait, func(job *runtimeJob) { a.resumeMixedJob(p, job) })
}

func (a *App) mixedReceipt(ctx context.Context, c *coreapi.Client, id string) (*coreapi.ApplyResponse, bool) {
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	h, err := c.ApplyStatus(probe, id)
	s := a.core.State()
	return h.Receipt, err == nil && a.core.Control() == c && s.PID > 0 && h.PID == s.PID && h.StartedAt.Equal(s.StartedAt) &&
		h.Stage == "" && h.Receipt != nil && h.Receipt.ID == id && h.Receipt.ConfigHash == h.ConfigHash && h.Receipt.MixedRepairPort == a.mixedPort
}

func (a *App) resumeMixed(p *mixedOutage) { a.resumeMixedJob(p, nil) }

func (a *App) resumeMixedJob(p *mixedOutage, job *runtimeJob) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if a.mixedRetry != p || job != nil && !job.current() {
		return
	}
	// A refused TUN switch advances tunEpoch without replacing Mixed.
	// Retire an obsolete owner even if the change happened during IPC.
	defer a.refreshMixedRetry()
	if !p.owner.current(a) || a.stopping() || a.core.Control() != p.client || a.mixedID != p.id || a.mixedPort != p.port {
		return
	}
	ctx, cancel := context.WithTimeout(a.ctx, 7*time.Second)
	defer cancel()
	// Always use the private API. An arbitrary process accepting SOCKS on
	// our old port is not authority to restore a system proxy or send URLs.
	err := p.client.RepairMixed(ctx, p.id)
	if !p.owner.current(a) || a.stopping() {
		return
	}
	var api *coreapi.APIError
	if errors.As(err, &api) && api.Status == http.StatusServiceUnavailable {
		a.scheduleMixedRepair(p)
		return
	}
	res, ok := a.mixedReceipt(a.ctx, p.client, p.id)
	if a.stopping() || !p.owner.current(a) || a.core.Control() != p.client {
		return
	}
	if !ok || !res.MixedChecked || res.MixedError != "" || res.MixedPort != p.port {
		a.scheduleMixedRepair(p)
		return
	}
	a.mixedRetry = nil
	wasReady := a.core.Client() == p.client
	a.updateState(func(s *AppState) {
		s.MixedPort = p.port
		if s.ConfigError == p.message {
			s.ConfigError = ""
		}
	})
	if !wasReady {
		if !a.core.Configured(p.client, nil) {
			return
		}
		a.watchReadySession(p.client)
		a.ts.coreReady()
	}
	a.note(diag.MixedRecovered, nil, p.port, 0)
	st := a.settings.Get()
	a.applyReadyProxy(st)
	if st.Tun.Enabled && !a.snapshot().Tun && a.core.State().Privileged {
		a.retryTunListener(p.client, 0)
	} else if res.MeshPaused && a.applyRetry == nil && (st.Tailscale.Mode == "embedded" || st.EasyTier.Mode == "external") {
		// Don't replay the entire configuration after ordinary outages. A
		// suspended node needs fresh credentials from current preferences.
		if time.Since(a.meshResumeAt) >= time.Minute {
			a.meshResumeAt = time.Now()
			a.scheduleApply()
		} else {
			a.scheduleApplyRecovery(&applyRecovery{client: p.client, epoch: a.tunEpoch.Load(), delay: 30 * time.Second})
		}
	}
}

// A TUN refresh also returns the current mixed listener status. A failed
// check must not invalidate an independently verified tunnel.
func (a *App) noteReopenMixedLocked(c *coreapi.Client, res coreapi.ApplyResponse) error {
	port := a.snapshot().MixedPort
	if res.MixedError == "" && res.MixedPort == port && port > 0 {
		return nil
	}
	err := errors.New("mixed listener changed during TUN recovery")
	if res.MixedError != "" {
		err = errors.New(res.MixedError)
	}
	if a.mixedPort > 0 && res.ID == a.mixedID && res.MixedRepairPort == a.mixedPort {
		if res.MixedError != "" {
			a.markMixedOffline(c, err)
		}
	} else if a.core.Configured(c, err) && a.applyRetry == nil {
		a.scheduleApplyRecovery(&applyRecovery{client: c, epoch: a.tunEpoch.Load()})
	}
	return err
}
