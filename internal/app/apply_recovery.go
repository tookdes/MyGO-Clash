package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/diag"
)

// Only failures that belong to a specific generated profile may trigger
// automatic rollback. Do not infer the failed revision from Current().
type profileApplyError struct {
	err  error
	ctx  context.Context // transient generation token captured by Generate
	uid  string
	hash [32]byte
}

func (e *profileApplyError) Error() string { return e.err.Error() }
func (e *profileApplyError) Unwrap() error { return e.err }

// Only retain the identity of an outstanding write. The configuration may
// contain credentials and must be regenerated from current preferences.
type applyRecovery struct {
	client      *coreapi.Client
	epoch       uint64
	id          string
	fingerprint [32]byte
	delay       time.Duration
	busyPort    int    // compatibility fallback for pre-probe helpers
	bindID      string // private availability check for an explicitly rejected apply
	conflicts   int    // full attempts rejected for bind conflicts
	failures    int    // all failed full attempts, never lightweight checks
	sawBusy     bool   // while paused, require a real busy -> free transition
	receiptOnly bool   // a late acknowledgement must never authorize a new POST
	timer       *time.Timer
}

func fingerprint(req coreapi.ApplyRequest) [32]byte {
	sum := sha256.Sum256([]byte(req.Config))
	req.ID, req.Config = "", hex.EncodeToString(sum[:])
	// Rebuilding the same EasyTier table allocates a fresh IPC revision.
	// Compare intent (including the actual answers), not delivery order.
	// Copy both pointers so the live request keeps its ordering fence.
	if req.EasyTier != nil && req.EasyTier.DNS != nil {
		mesh, dns := *req.EasyTier, *req.EasyTier.DNS
		dns.Revision = 0
		mesh.DNS = &dns
		req.EasyTier = &mesh
	}
	data, _ := json.Marshal(req)
	return sha256.Sum256(data)
}

// A selection restore is secondary: an unavailable proxy list must not
// revoke an already verified mixed listener. Re-read choices on each try.
func (a *App) retrySelections(c *coreapi.Client, uid string, applied time.Time) {
	session, owner := a.core.Checks()
	if session == nil || owner != c {
		return
	}
	for delay := time.Second; delay <= 8*time.Second; delay *= 2 {
		select {
		case <-a.ctx.Done():
			return
		case <-session.Done():
			return
		case <-time.After(delay):
		}
		a.applyMu.Lock()
		s := a.snapshot()
		if session.Err() != nil || a.core.Client() != c || !s.AppliedAt.Equal(applied) || s.ProfileUID != uid || a.stopping() {
			a.applyMu.Unlock()
			return
		}
		ctx, cancel := context.WithTimeout(session, 4*time.Second)
		err := a.restoreSelections(ctx, c, uid)
		cancel()
		a.applyMu.Unlock()
		if err == nil || errors.Is(err, context.Canceled) {
			return
		}
	}
}

func transientApplyError(err error) bool {
	var api *coreapi.APIError
	if !errors.As(err, &api) {
		return !errors.Is(err, coremgr.ErrNotRunning)
	}
	switch api.Status {
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusFailedDependency, http.StatusTooManyRequests:
		return true
	}
	return api.Status >= 500
}

func (a *App) prepareApplyRetry(p *applyRecovery, err error, port int) {
	p.failures++
	defer func() {
		code := diag.ApplyRetry
		if p.bindID != "" || p.busyPort != 0 {
			code = diag.ApplyConflict
		}
		a.note(code, err, port, p.failures)
	}()
	var api *coreapi.APIError
	if !errors.As(err, &api) || api.Status != http.StatusConflict {
		return
	}
	p.conflicts++
	if p.bindID == "" && (strings.HasPrefix(api.Message, "mixed TCP:") || strings.HasPrefix(api.Message, "mixed UDP:")) {
		if s := a.snapshot(); !s.Ready || s.MixedPort != port {
			p.busyPort = port
		}
	}
	// The last confirmed bind rejection is already an occupied sample.
	// Credit it only on initially opening the circuit; another rejection
	// on the recovery attempt must not create an endless free/retry loop.
	if (p.conflicts == 5 && p.failures <= maxApplyFailures || p.failures == maxApplyFailures && p.conflicts < 5) && (p.bindID != "" || p.busyPort != 0) {
		p.sawBusy = true
	}
}

// Never send probes (let alone credentials) to an unknown owner. This
// checks only loopback availability; the core still checks the exact bind
// before committing. It is not evidence that the listener is ours.
func mixedPortAvailable(ctx context.Context, port int) bool {
	var cfg net.ListenConfig
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	l, err := cfg.Listen(ctx, "tcp4", addr)
	if err != nil {
		return false
	}
	_ = l.Close()
	pc, err := cfg.ListenPacket(ctx, "udp4", addr)
	if err != nil {
		return false
	}
	_ = pc.Close()
	return true
}

func recoveryDelay(previous time.Duration, portCheck bool) time.Duration {
	// Give short-lived startup races a bounded burst, then leave the
	// expensive path cold. A lightweight check can run more frequently.
	if portCheck {
		return min(time.Minute, max(3*time.Second, previous*2))
	}
	if previous >= 48*time.Second {
		return min(15*time.Minute, max(5*time.Minute, 2*previous))
	}
	return max(3*time.Second, previous*2)
}

// Check a known conflict in the same core and network namespace, before
// decrypting a profile, executing its extensions or rebuilding providers.
// An unavailable IPC is not evidence the port was released. A superseded
// check instead requires regenerating current intent, never reusing YAML.
func (a *App) retryBindReady(ctx context.Context, p *applyRecovery) bool {
	if p.bindID != "" {
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		free, err := p.client.BindAvailable(probe, p.bindID)
		var api *coreapi.APIError
		if errors.As(err, &api) && (api.Status == http.StatusConflict || api.Status == http.StatusNotFound) {
			return true
		}
		return err == nil && free
	}
	return p.busyPort == 0 || a.settings.Get().Clash.MixedPort != p.busyPort || mixedPortAvailable(ctx, p.busyPort)
}

// Only expensive configuration replays are budgeted. Socket checks and
// the user's proxy guard have separate lifetimes. Editing or manually
// reloading the profile (or a new core) starts a fresh series.
const maxApplyFailures = 8

// Called under applyMu. An expired timer must not indefinitely block
// routesOnly or listener checks, nor clear a newer timer.
func (a *App) retireApplyRetry(p *applyRecovery) {
	if p != nil && a.applyRetry == p {
		if p.timer != nil {
			p.timer.Stop()
		}
		a.applyRetry = nil
	}
}

// Under applyMu. A TUN transition can be rejected before a new apply.
// Replace stale callbacks, not the budget of the same core. Never mutate
// a generation already being probed outside the lock.
func (a *App) refreshApplyEpoch(c *coreapi.Client) {
	epoch := a.tunEpoch.Load()
	if p := a.applyRetry; p != nil && (p.client != c || p.epoch != epoch) {
		a.retireApplyRetry(p)
		if c != nil && c == p.client && !a.stopping() {
			next := *p
			next.epoch, next.timer = epoch, nil
			if a.applyPaused == c {
				// A probe was handed off just before the epoch changed.
				a.armPausedProbe(&next)
			} else {
				a.scheduleApplyRecovery(&next)
			}
		}
	}
	if p := a.pausedProbe; p != nil && p.epoch != epoch && p.client == c && a.applyPaused == c && !a.stopping() {
		p.timer.Stop()
		next := *p
		next.epoch = epoch
		a.armPausedProbe(&next)
	}
}

// Called with applyMu held. Clearing the pointer also fences callbacks
// which have already left the timer and are waiting for an IPC response.
func (a *App) clearApplyPause() {
	if a.applyPaused == nil {
		return
	}
	if p := a.pausedProbe; p != nil && p.timer != nil {
		p.timer.Stop()
	}
	a.applyPaused, a.pausedProbe = nil, nil
	a.updateState(func(s *AppState) { s.ApplyPaused = false })
}

const pausedProbeInterval = 15 * time.Minute

func (a *App) armPausedProbe(p *applyRecovery) {
	a.pausedProbe = p
	p.timer = time.AfterFunc(pausedProbeInterval, func() { a.probePausedApply(p) })
}

// A green health endpoint is not evidence that a failed apply recovered.
// Only resume on a verified late receipt (read-only) or a port observed
// occupied *and then* released. Carry the spent budget across that attempt.
func (a *App) probePausedApply(p *applyRecovery) {
	current := func() bool {
		if a.pausedProbe != p || a.applyPaused != p.client || a.stopping() || a.core.Control() != p.client {
			return false
		}
		a.refreshApplyEpoch(p.client)
		return a.pausedProbe == p
	}
	a.applyMu.Lock()
	live := current()
	a.applyMu.Unlock()
	if !live {
		return
	}
	ctx, cancel := context.WithTimeout(a.ctx, 3*time.Second)
	defer cancel()
	var checked, free, receipt bool
	switch {
	case p.bindID != "":
		ok, err := p.client.BindAvailable(ctx, p.bindID)
		checked, free = err == nil, ok
		var api *coreapi.APIError
		if errors.As(err, &api) && (api.Status == http.StatusNotFound || api.Status == http.StatusConflict) {
			// Lost binding record: allow one regeneration on the initial
			// rejection credit, never interpret repeated errors as busy.
			checked, free = true, true
		}
	case p.busyPort != 0:
		free = mixedPortAvailable(ctx, p.busyPort)
		checked = ctx.Err() == nil && a.settings.Get().Clash.MixedPort == p.busyPort
	case p.id != "":
		h, err := p.client.ApplyStatus(ctx, p.id)
		state := a.core.State()
		receipt = err == nil && h.PID > 0 && h.PID == state.PID && h.StartedAt.Equal(state.StartedAt) && h.Stage == "" && h.Receipt != nil && h.Receipt.ID == p.id
	}
	a.applyMu.Lock()
	if !current() {
		a.applyMu.Unlock()
		return
	}
	if checked && !free {
		p.sawBusy = true
	}
	if !receipt && !(checked && free && p.sawBusy) {
		a.armPausedProbe(p)
		a.applyMu.Unlock()
		return
	}
	p.receiptOnly = receipt
	a.pausedProbe, a.applyRetry = nil, p
	a.applyMu.Unlock()
	applyCtx, stop := context.WithTimeout(a.ctx, 3*time.Minute)
	defer stop()
	if err := a.runApply(applyCtx, nil, false, nil, 0, p); err != nil && !errors.Is(err, context.Canceled) && !a.rollbackRejectedApply(err) {
		log.Printf("core: recovering paused configuration: %v", err)
	}
}

func (a *App) scheduleApplyRecovery(p *applyRecovery) {
	if a.applyPaused == p.client && p.client != nil {
		return
	}
	if a.applyRetry != nil && a.applyRetry != p {
		return
	}
	if a.stopping() || a.core.Control() != p.client {
		a.retireApplyRetry(p)
		return
	}
	if p.epoch != a.tunEpoch.Load() {
		if a.applyRetry == p {
			a.refreshApplyEpoch(p.client)
		}
		return
	}
	if p.conflicts >= 5 || p.failures >= maxApplyFailures {
		a.retireApplyRetry(p)
		a.applyPaused = p.client
		a.note(diag.ApplyPaused, nil, p.busyPort, p.failures)
		a.updateState(func(s *AppState) { s.ApplyPaused = true })
		if p.bindID != "" || p.busyPort != 0 || p.id != "" {
			a.armPausedProbe(p)
		}
		log.Printf("core: automatic configuration retries paused after %d failures (%d conflicts); reload or edit to retry", p.failures, p.conflicts)
		a.notify(Notice{Level: "warning", Message: tr(a, "applyFailed"), Detail: locales.HotkeyReactivateProfile(), Page: "profiles"})
		return
	}
	p.delay = recoveryDelay(p.delay, p.busyPort != 0 || p.bindID != "")
	a.applyRetry = p
	p.timer = time.AfterFunc(p.delay, func() {
		ctx, cancel := context.WithTimeout(a.ctx, 3*time.Minute)
		defer cancel()
		if a.stopping() || a.core.Control() != p.client || a.tunEpoch.Load() != p.epoch {
			a.applyMu.Lock()
			if a.applyRetry == p {
				a.scheduleApplyRecovery(p)
			}
			a.applyMu.Unlock()
			return
		}
		if !a.retryBindReady(ctx, p) {
			a.applyMu.Lock()
			if p == a.applyRetry {
				a.scheduleApplyRecovery(p)
			}
			a.applyMu.Unlock()
			return
		}
		if err := a.runApply(ctx, nil, false, nil, 0, p); err != nil && !errors.Is(err, context.Canceled) && !a.rollbackRejectedApply(err) {
			log.Printf("core: retrying configuration: %v", err)
		}
	})
}

// Query a committed operation rather than guessing from a green health
// endpoint. Equal YAML alone is not sufficient proof of a completed reload.
func (a *App) applyReceipt(ctx context.Context, p *applyRecovery, raw string) (*coreapi.ApplyResponse, error) {
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	h, err := p.client.ApplyStatus(probe, p.id)
	if err != nil {
		return nil, err
	}
	s := a.core.State()
	if a.core.Control() != p.client || h.PID != s.PID || h.PID <= 0 || !h.StartedAt.Equal(s.StartedAt) {
		return nil, errors.New("core identity changed during configuration")
	}
	if h.Stage != "" {
		return nil, fmt.Errorf("core still applying configuration (%s)", h.Stage)
	}
	if h.Receipt == nil || h.Receipt.ID != p.id {
		return nil, nil // rejected before commit, or older service
	}
	sum := sha256.Sum256([]byte(raw))
	if h.ConfigHash != hex.EncodeToString(sum[:]) || h.Receipt.ConfigHash != h.ConfigHash || h.AppliedAt.IsZero() {
		return nil, errors.New("inconsistent core apply receipt")
	}
	return h.Receipt, nil
}

func (a *App) sendApply(ctx context.Context, req coreapi.ApplyRequest, p *applyRecovery) (coreapi.ApplyResponse, error) {
	if p.id != "" && fingerprint(req) == p.fingerprint {
		// A late commit may have arrived while the app was backing off.
		res, err := a.applyReceipt(ctx, p, req.Config)
		if err != nil {
			return coreapi.ApplyResponse{}, err
		}
		if res != nil {
			return *res, nil
		}
	}
	if p.receiptOnly {
		// No point in regenerating the current profile every fifteen
		// minutes for a receipt that can no longer satisfy this intent.
		p.id = ""
		return coreapi.ApplyResponse{}, errors.New("late core receipt no longer matches the pending configuration")
	}
	p.id = ""
	req.ID = rand.Text()
	res, err := a.core.Apply(ctx, p.client, req)
	if err == nil {
		if res.ID != "" && res.ID != req.ID {
			return coreapi.ApplyResponse{}, errors.New("unexpected core apply receipt")
		}
		return res, nil
	}
	var api *coreapi.APIError
	if errors.As(err, &api) && api.Status == http.StatusConflict && api.BindRetryID == req.ID {
		p.bindID = req.ID
	}
	if errors.As(err, &api) && api.Status < 500 || a.core.Control() != p.client {
		return res, err
	}
	p.id, p.fingerprint = req.ID, fingerprint(req)
	if ctx.Err() == nil {
		if ack, _ := a.applyReceipt(ctx, p, req.Config); ack != nil {
			return *ack, nil
		}
	}
	return res, err
}
