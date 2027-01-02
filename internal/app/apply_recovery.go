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
	"github.com/mygo-clash/mygo-clash/internal/profiles"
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
	owner       runtimeFence // armed under applyMu; never grant an old probe a new session
	client      *coreapi.Client
	epoch       uint64
	id          string
	gate        string // gate claimed by the outstanding request
	generation  uint64 // exact local profile generation, including A-B-A edits
	activation  profiles.Activation
	outcome     applyOutcome
	fingerprint [32]byte
	delay       time.Duration
	busyPort    int    // compatibility fallback for pre-probe helpers
	bindID      string // private availability check for an explicitly rejected apply
	conflicts   int    // full attempts rejected for bind conflicts
	failures    int    // all failed full attempts, never lightweight checks
	sawBusy     bool   // while paused, require a real busy -> free transition
	bindResumed bool   // the single rejection credit has already funded a POST
	receiptOnly bool   // a late acknowledgement must never authorize a new POST
	timer       runtimeTimer
}

func fingerprint(req coreapi.ApplyRequest) [32]byte {
	sum := sha256.Sum256([]byte(req.Config))
	req.ID, req.Gate, req.Config = "", "", hex.EncodeToString(sum[:])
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
	fence := a.runtimeFence()
	delay := time.Second
	a.afterRuntime(workSelections, delay, func(j *runtimeJob) {
		a.applyMu.Lock()
		defer a.applyMu.Unlock()
		s := a.snapshot()
		if !j.current() || !fence.current(a) || session.Err() != nil || a.core.Client() != c || !s.AppliedAt.Equal(applied) || s.ProfileUID != uid || a.stopping() {
			return
		}
		rt := a.runtimeConfig()
		if rt == nil || rt.ProfileUID != uid {
			return
		}
		ctx, cancel := context.WithTimeout(session, 4*time.Second)
		err := a.restoreSelections(ctx, c, rt)
		cancel()
		if err != nil && !errors.Is(err, context.Canceled) && delay < 8*time.Second {
			delay *= 2
			j.again(delay)
		}
	})
}

func transientApplyError(err error) bool {
	var api *coreapi.APIError
	if !errors.As(err, &api) {
		return !errors.Is(err, coremgr.ErrNotRunning) && !errors.Is(err, coremgr.ErrUnsupportedApply)
	}
	switch api.Status {
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusFailedDependency, http.StatusTooManyRequests:
		return true
	}
	return api.Status >= 500
}

func (a *App) prepareApplyRetry(p *applyRecovery, err error, port int) {
	// A read-only late acknowledgement resolves an already counted attempt.
	if !p.receiptOnly {
		p.failures++
	}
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
	// The rejection may arrive *after* the circuit opened on a lost reply.
	// Once the credit funds a retry, require a new observed busy -> free
	// transition, even if the next rejection is also delivered late.
	if !p.bindResumed && (p.conflicts >= 5 || p.failures >= maxApplyFailures) && (p.bindID != "" || p.busyPort != 0) {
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

// Handing a pending timer to a replacement readiness session must neither
// charge another backoff step nor postpone its original deadline.
func remainingRuntimeWait(timer runtimeTimer, fallback time.Duration) time.Duration {
	if j, ok := timer.(*runtimeJob); ok {
		if wait := time.Until(j.due); wait > 0 {
			return wait
		}
	}
	// Already dispatched: do not turn a stale probe into a tight loop.
	return fallback
}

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
	owner := a.runtimeFence()
	if p := a.applyRetry; p != nil && (p.client != c || p.epoch != epoch || p.owner.client != nil && p.owner != owner) {
		a.retireApplyRetry(p)
		if c != nil && c == p.client && owner.client == c && !a.stopping() && (p.owner.client == nil || p.owner.intent == owner.intent) {
			next := *p
			next.epoch, next.timer = epoch, nil
			if a.applyPaused == c {
				// A probe was handed off just before the epoch changed.
				a.armPausedProbe(&next)
			} else {
				a.armApplyRetry(&next, remainingRuntimeWait(p.timer, p.delay))
			}
		}
	}
	if p := a.pausedProbe; p != nil && (p.epoch != epoch || p.owner != owner) && p.client == c && a.applyPaused == c && !a.stopping() {
		if p.owner.intent != owner.intent {
			a.clearApplyPause()
			return
		}
		p.timer.Stop()
		next := *p
		next.epoch = epoch
		a.armPausedAfter(&next, remainingRuntimeWait(p.timer, pausedProbeInterval))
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
	a.armPausedAfter(p, pausedProbeInterval)
}

func (a *App) armPausedAfter(p *applyRecovery, wait time.Duration) {
	a.pausedProbe = p
	p.owner = a.runtimeFence()
	p.timer = a.afterRuntime(workApply, wait, func(job *runtimeJob) { a.probePausedJob(p, job) })
}

// A green health endpoint is not evidence that a failed apply recovered.
// Only resume on a verified late receipt (read-only) or a port observed
// occupied *and then* released. Carry the spent budget across that attempt.
func (a *App) probePausedApply(p *applyRecovery) { a.probePausedJob(p, nil) }

func (a *App) probePausedJob(p *applyRecovery, job *runtimeJob) {
	current := func() bool {
		if job != nil && !job.current() {
			return false
		}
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
		committed := h.Receipt != nil && h.Receipt.ID == p.id
		rejected := p.gate != "" && h.ApplyGate != "" && h.ApplyGate != p.gate && h.Rejected != nil && h.Rejected.ID == p.id
		receipt = err == nil && h.PID > 0 && h.PID == state.PID && h.StartedAt.Equal(state.StartedAt) && h.Stage == "" && (committed || rejected)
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
	if !receipt {
		p.bindResumed = true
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
	a.armApplyRetry(p, p.delay)
}

func (a *App) armApplyRetry(p *applyRecovery, wait time.Duration) {
	a.applyRetry = p
	owner := a.runtimeFence()
	p.owner = owner
	p.timer = a.afterRuntime(workApply, wait, func(job *runtimeJob) {
		ctx, cancel := context.WithTimeout(a.ctx, 3*time.Minute)
		defer cancel()
		if a.stopping() || !owner.current(a) || a.core.Control() != p.client || a.tunEpoch.Load() != p.epoch {
			a.applyMu.Lock()
			if a.applyRetry == p && job.current() {
				if a.stopping() {
					a.retireApplyRetry(p)
				} else {
					a.refreshApplyEpoch(a.core.Control())
				}
			}
			a.applyMu.Unlock()
			return
		}
		if !a.retryBindReady(ctx, p) {
			a.applyMu.Lock()
			if p == a.applyRetry && job.current() {
				if !owner.current(a) {
					a.refreshApplyEpoch(a.core.Control())
				} else {
					a.scheduleApplyRecovery(p)
				}
			}
			a.applyMu.Unlock()
			return
		}
		if !job.current() {
			return
		}
		if err := a.runApply(ctx, nil, false, nil, 0, p); err != nil && !errors.Is(err, context.Canceled) && !a.rollbackRejectedApply(err) {
			log.Printf("core: retrying configuration: %v", err)
		}
	})
}

// An untagged HTTP error is not a rejection by a transactional core.
// In particular a 400 from the transport cannot authorize subscription undo.
type applyOutcome uint8

const (
	applyPrepared applyOutcome = iota
	applyUncertain
	applyRejected
	applyCommitted
)

// Even an error may describe a committed configuration (for instance,
// Mixed could be down). Never switch profiles back on such an error.
type preserveIntentError struct{ cause error }

func (e *preserveIntentError) Error() string { return e.cause.Error() }
func (e *preserveIntentError) Unwrap() error { return e.cause }

func (p *applyRecovery) reject(api *coreapi.APIError) error {
	if api.Status == http.StatusConflict && api.BindRetryID == p.id {
		p.bindID = p.id
	}
	p.outcome, p.id, p.gate = applyRejected, "", ""
	return api
}

func (a *App) transactionStatus(ctx context.Context, c *coreapi.Client, id string) (coreapi.Health, error) {
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	h, err := c.ApplyStatus(probe, id)
	if err != nil {
		if ctx.Err() != nil {
			return h, ctx.Err()
		}
		return h, fmt.Errorf("read configuration status: %v", err)
	}
	s := a.core.State()
	if a.core.Control() != c || h.PID != s.PID || h.PID <= 0 || !h.StartedAt.Equal(s.StartedAt) || s.GatedApply && h.ApplyGate == "" {
		return h, errors.New("core identity or transaction support changed during configuration")
	}
	if h.Stage != "" {
		return h, fmt.Errorf("core still applying configuration (%s)", h.Stage)
	}
	return h, nil
}

func validApplyResponse(res *coreapi.ApplyResponse, id, raw string) bool {
	sum := sha256.Sum256([]byte(raw))
	return validReceipt(res, id, hex.EncodeToString(sum[:]))
}

func validReceipt(res *coreapi.ApplyResponse, id, hash string) bool {
	if res == nil || res.ID != id || res.ConfigHash != hash || res.AppliedAt.IsZero() || res.TunEnabled == nil {
		return false
	}
	if res.MixedError == "" {
		if !res.MixedChecked || res.MixedPort <= 0 || res.MixedRepairPort != res.MixedPort {
			return false
		}
	} else if res.MixedChecked || res.MixedPort != 0 {
		return false
	}
	return res.TunState == nil || *res.TunEnabled && res.TunState.Revision.ConfigHash == res.ConfigHash && res.TunState.Revision.AppliedAt.Equal(res.AppliedAt)
}

// Retain only the identity of the last published revision, never the YAML.
// This is a lookup key, not proof that its listeners survived a lost RPC.
type verifiedApply struct {
	client   *coreapi.Client
	id       string
	revision coreapi.RuleRevision
	port     int
}

// A late negative receipt proves the candidate did not commit. To restore
// readiness, independently re-read the previous ID on this exact process.
// Matching YAML alone cannot distinguish two successive live revisions.
func (a *App) resumeRejectedLocked(c *coreapi.Client, retry *applyRecovery, rejection error) bool {
	v := a.lastVerified
	var api *coreapi.APIError
	if retry == nil || retry.gate == "" || retry.id == "" || !errors.As(rejection, &api) || api.RejectedID != retry.id ||
		v.client != c || v.id == "" || v.revision.ConfigHash == "" || v.port <= 0 || a.stopping() {
		return false
	}
	h, err := a.transactionStatus(a.ctx, c, v.id)
	r := h.Receipt
	if err != nil || h.Rejected != nil || h.ApplyGate == "" || h.ConfigHash != v.revision.ConfigHash || !h.AppliedAt.Equal(v.revision.AppliedAt) ||
		!validReceipt(r, v.id, h.ConfigHash) || !r.AppliedAt.Equal(h.AppliedAt) || r.MixedError != "" || r.MixedPort != v.port {
		return false
	}
	tun := *r.TunEnabled && a.checkLiveTun(r.TunState) == nil
	if a.stopping() || a.core.Control() != c {
		return false
	}
	a.setMixedCommit(*r, v.port)
	a.tunOwner, a.tunState = c, r.TunState
	a.mu.Lock()
	a.state.Tun, a.state.MixedPort = tun, v.port
	a.mu.Unlock()
	return true
}

// Consume only an exact, terminal acknowledgement. If the original gate
// remains unclaimed, a new attempt must race for that SAME gate. Never
// fetch a fresher gate between the negative observation and the retry.
func (a *App) applyReceipt(ctx context.Context, p *applyRecovery, raw string) (*coreapi.ApplyResponse, error) {
	h, err := a.transactionStatus(ctx, p.client, p.id)
	if err != nil {
		return nil, err
	}
	if p.gate != "" {
		if h.ApplyGate == p.gate {
			if h.Receipt != nil || h.Rejected != nil {
				return nil, errors.New("receipt for unclaimed transaction")
			}
			return nil, nil
		}
		if r := h.Rejected; r != nil && r.ID == p.id && h.Receipt == nil && r.Status >= 400 && r.Status < 600 {
			api := &coreapi.APIError{Status: r.Status, RejectedID: r.ID, Message: "core rejected configuration before commit: " + http.StatusText(r.Status)}
			if r.BindRetry {
				api.BindRetryID = r.ID
			}
			return nil, p.reject(api)
		}
		if h.Rejected != nil || h.Receipt == nil || !validApplyResponse(h.Receipt, p.id, raw) || !h.Receipt.AppliedAt.Equal(h.AppliedAt) {
			return nil, errors.New("configuration acknowledgement missing or superseded")
		}
	}
	if h.Receipt == nil || h.Receipt.ID != p.id {
		return nil, nil
	}
	sum := sha256.Sum256([]byte(raw))
	if h.ConfigHash != hex.EncodeToString(sum[:]) || h.Receipt.ConfigHash != h.ConfigHash || h.AppliedAt.IsZero() {
		return nil, errors.New("inconsistent core apply receipt")
	}
	p.outcome = applyCommitted
	return h.Receipt, nil
}

func (a *App) sendApply(ctx context.Context, req coreapi.ApplyRequest, p *applyRecovery) (coreapi.ApplyResponse, error) {
	return a.sendApplyFor(ctx, req, p, nil)
}

func (a *App) sendApplyFor(ctx context.Context, req coreapi.ApplyRequest, p *applyRecovery, listener *tunFence) (coreapi.ApplyResponse, error) {
	var zero coreapi.ApplyResponse
	gated := a.core.State().GatedApply
	fp := fingerprint(req)
	if p.id != "" && fp == p.fingerprint {
		p.outcome = applyUncertain
		res, err := a.applyReceipt(ctx, p, req.Config)
		if err != nil {
			return zero, err
		}
		if res != nil {
			return *res, nil
		}
		req.Gate = p.gate
		if gated {
			// Another copy may still be in flight. Whichever copy wins,
			// its terminal receipt must remain identifiable by this ID.
			req.ID = p.id
		}
	}
	if p.receiptOnly {
		p.id = ""
		return zero, errors.New("late core receipt no longer matches the pending configuration")
	}
	if gated && req.Gate == "" {
		h, err := a.transactionStatus(ctx, p.client, "")
		if err != nil {
			return zero, err
		}
		req.Gate = h.ApplyGate
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	retransmit := req.ID != ""
	if !retransmit {
		req.ID = rand.Text()
	}
	if listener != nil && !listener.current(a) || gated && !a.profiles.CurrentGeneration(p.generation) {
		return zero, context.Canceled
	}
	p.id, p.gate, p.fingerprint, p.outcome = req.ID, req.Gate, fp, applyUncertain
	res, err := a.core.Apply(ctx, p.client, req)
	if err == nil {
		if gated && validApplyResponse(&res, req.ID, req.Config) || !gated && (res.ID == "" || res.ID == req.ID) {
			p.outcome = applyCommitted
			return res, nil
		}
		err = errors.New("unexpected core apply receipt")
	}
	if !retransmit && errors.Is(err, coremgr.ErrUnsupportedApply) {
		p.outcome, p.id, p.gate = applyPrepared, "", ""
		return zero, err
	}
	var api *coreapi.APIError
	if errors.As(err, &api) && (gated && api.RejectedID == req.ID || !gated && api.Status < 500) {
		return zero, p.reject(api)
	}
	if a.core.Control() == p.client && !a.stopping() {
		// Disconnecting the caller is not an abort after the commit point.
		ack, checkErr := a.applyReceipt(a.ctx, p, req.Config)
		if ack != nil {
			return *ack, nil
		}
		if p.outcome == applyRejected {
			return zero, checkErr
		}
	}
	if gated && api != nil {
		if !retransmit && api.Status == http.StatusConflict && api.ClaimLostID == req.ID {
			// No copy of this new request crossed commit. The competing
			// transaction's outcome is unknown: regenerate current intent
			// on backoff instead of looking forever for a nonexistent ID.
			p.id, p.gate = "", ""
		}
		// Do not unwrap an unverified 4xx into a permanent profile failure.
		return zero, fmt.Errorf("configuration outcome not acknowledged (HTTP %d)", api.Status)
	}
	return zero, err
}
