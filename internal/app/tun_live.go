package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/diag"
)

var errTunProbe = errors.New("cannot verify the TUN interface")

func (a *App) checkLiveTun(want *coreapi.TunState) error {
	if want == nil || want.Device == "" || len(want.Addresses)+len(want.Routes) == 0 {
		return errTunProbe // a name alone can belong to a different VPN after sleep
	}
	probe := a.probeTun
	if probe == nil {
		probe = observeTun
	}
	o, err := probe(want)
	if err != nil {
		return fmt.Errorf("%w: %v", errTunProbe, err)
	}
	return o.check(want)
}

func (a *App) sameTun(c *coreapi.Client, epoch uint64) bool {
	st := a.settings.Get()
	return st.Tun.Enabled && st.CoreMode != "sidecar" && epoch == a.tunEpoch.Load() && c != nil && c == a.core.Client() && !a.stopping()
}

// The fast listener retries finish after 3+6+12+24 seconds. Keep checking
// for passive recovery, but don't start another burst for a persistent fault.
const tunSlowRetry = 5 * time.Minute

func (a *App) watchTun(session context.Context, c *coreapi.Client) {
	if !a.core.State().Privileged {
		return
	}
	epoch := a.tunEpoch.Load()
	next := time.Now().Add(tunSlowRetry)
	const interval = 30 * time.Second
	a.afterRuntime(workCheckTun, interval, func(j *runtimeJob) {
		if session.Err() != nil || !j.current() {
			return
		}
		now := time.Now()
		// A rejected switch may advance the epoch but leave the same
		// checks session alive. Renew the observation, not a retry burst.
		if current := a.tunEpoch.Load(); current != epoch {
			epoch, next = current, now.Add(tunSlowRetry)
		}
		if a.startMu.TryLock() {
			if j.current() {
				next = a.pollTunLocked(session, c, epoch, now, next)
			}
			a.startMu.Unlock()
		}
		if session.Err() == nil {
			j.again(interval)
		}
	})
}

func (a *App) pollTunLocked(session context.Context, c *coreapi.Client, epoch uint64, now, next time.Time) time.Time {
	fence := a.tunFence()
	if session.Err() != nil || fence.epoch != epoch || fence.client != c || !a.sameTun(c, epoch) {
		return next
	}
	if a.stopCoreRetry != nil {
		return next // the deferred operation rechecks its own evidence, including DNS
	}
	if a.snapshot().Tun {
		_ = a.recoverTunFor(fence, false)
		return now.Add(tunSlowRetry)
	}
	if now.Before(next) {
		a.applyMu.Lock()
		defer a.applyMu.Unlock()
		if session.Err() != nil || !fence.current(a) || a.tunOwner != c || a.tunState == nil || a.applyRetry != nil || a.snapshot().Tun {
			return next
		}
		if a.checkLiveTun(a.tunState) == nil && session.Err() == nil && fence.current(a) && a.sameTun(c, epoch) {
			a.publishTunCheck(c, nil)
		}
		return next
	}
	// Use the exhausted attempt number: one repair, never another fast loop.
	a.reconcileTunLocked(fence, session, 4)
	return now.Add(tunSlowRetry)
}

// A missing interface, address or route must persist across two samples.
// Never hold applyMu during the grace period. A later apply can replace the
// listener even when it keeps the same process, session and interface name.
func (a *App) confirmTun(session context.Context, check func() error) error {
	first := check()
	if first == nil || errors.Is(first, errTunProbe) {
		return first
	}
	select {
	case <-session.Done():
		return context.Canceled
	case <-a.ctx.Done():
		return context.Canceled
	case <-time.After(time.Second):
	}
	second := check()
	if second != nil && !errors.Is(second, first) {
		return errTunProbe // still changing, or the second read was inconclusive
	}
	return second
}

// Older services expose only the live listener bit. A read error does not
// justify replacing the process, and a disabled listener is not healthy.
func legacyTunCheck(session context.Context, c *coreapi.Client) error {
	ctx, cancel := context.WithTimeout(session, 2*time.Second)
	defer cancel()
	rc, err := c.Configs(ctx)
	if err != nil {
		return errTunProbe
	}
	if !rc.Tun.Enable {
		return errTunUnavailable
	}
	return nil
}

// The wake timer may have expired while BeginSwitch hid Client(). Wait for
// that apply first. Do not disturb a healthy device or a working mixed proxy.
func (a *App) recoverLiveTunLocked(c *coreapi.Client, epoch uint64, wake bool) error {
	f := a.tunFence()
	if c != f.client || epoch != f.epoch {
		return context.Canceled
	}
	return a.recoverTunFor(f, wake)
}

func (a *App) recoverTunFor(fence tunFence, wake bool) error {
	c, epoch := fence.client, fence.epoch
	a.applyMu.Lock()
	if !fence.current(a) || !a.sameTun(c, epoch) || a.tunOwner != c || a.applyRetry != nil {
		a.applyMu.Unlock()
		return context.Canceled
	}
	session, owner := a.core.Checks()
	want, previous := a.tunState, a.snapshot()
	a.applyMu.Unlock()
	if session == nil || owner != c {
		return context.Canceled
	}
	if !previous.Core.Privileged {
		// A mixed-only sidecar can be promoted, but never restart it just
		// because the helper is still missing.
		if !wake || a.stopCoreRetry != nil {
			return context.Canceled
		}
		return a.startWithRecoveryLocked(a.ctx, a.coreRestartIntent, a.launcher, func(ctx context.Context, p coreLaunchPlan) error {
			if session.Err() != nil || !fence.current(a) || !a.sameTun(c, epoch) {
				return context.Canceled
			}
			if !p.serviceReady {
				return errServiceRestartDeferred
			}
			return a.launchCorePlan(ctx, p)
		})
	}
	if want == nil && !wake {
		return nil // no kernel identity to monitor on older services
	}
	check := func() error {
		if want == nil {
			return legacyTunCheck(session, c)
		}
		if err := a.checkLiveTun(want); err != nil || !wake {
			return err
		}
		return a.checkWakeDNS(session, want)
	}
	current := func() bool {
		return session.Err() == nil && fence.current(a) && a.sameTun(c, epoch) && a.tunOwner == c && a.tunState == want && a.applyRetry == nil && a.snapshot().AppliedAt.Equal(previous.AppliedAt)
	}
	err := a.confirmTun(session, check)
	a.applyMu.Lock()
	if !current() {
		a.applyMu.Unlock()
		return context.Canceled
	}
	if err == nil || errors.Is(err, errTunProbe) {
		if err == nil && want != nil && !a.snapshot().Tun {
			a.publishTunCheck(c, nil)
		}
		a.applyMu.Unlock()
		return err
	}
	a.publishTunCheck(c, err)
	if want == nil {
		// No revision-bound operation: retry the confirmed missing listener
		// on this session, never replace the whole core on resume.
		if previous.Tun {
			a.retryTunListener(c, 0)
		}
		a.applyMu.Unlock()
		return err
	}
	a.applyMu.Unlock()
	return a.startWithRecoveryLocked(a.ctx, a.coreRestartIntent, a.launcher, func(ctx context.Context, plan coreLaunchPlan) error {
		a.applyMu.Lock()
		defer a.applyMu.Unlock()
		if !current() {
			return context.Canceled
		}
		if !plan.serviceReady {
			return errServiceRestartDeferred
		}
		// The service probe or a deferred retry may have taken minutes.
		// Recheck before submitting the destructive operation.
		latest := check()
		if !current() {
			return context.Canceled
		}
		if latest == nil {
			a.publishTunCheck(c, nil)
			return nil
		}
		if !errors.Is(latest, err) {
			return errTunProbe
		}
		return a.reopenTun(ctx, fence, 0)
	})
}

// Called under startMu then applyMu. A transient IPC loss is not authority
// to kill a process or to label an unconfirmed reopen successful.
func (a *App) reopenTun(ctx context.Context, fence tunFence, attempt int) error {
	c, epoch := fence.client, fence.epoch
	if !fence.current(a) || !a.sameTun(c, epoch) {
		return context.Canceled
	}
	want := a.tunState
	if want == nil || want.Revision.ConfigHash == "" || want.Revision.AppliedAt.IsZero() {
		return errTunProbe
	}
	job, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	a.note(diag.TunReopen, nil, 0, attempt+1)
	res, err := c.ReopenTun(job, want.Revision)
	if !fence.current(a) || !a.sameTun(c, epoch) {
		return context.Canceled
	}
	if err != nil {
		a.publishTunCheck(c, err)
		var api *coreapi.APIError
		if errors.As(err, &api) && api.Status >= 400 && api.Status < 500 {
			if api.Status == http.StatusConflict {
				a.tunOwner = nil // a later apply must establish ownership again
			}
			return err
		}
		return errServiceRestartDeferred
	}
	for _, warning := range res.Warnings {
		a.notify(Notice{Level: "warning", Message: warning, Page: "settings/network"})
	}
	if res.TunEnabled != nil && !*res.TunEnabled {
		a.tunState = nil // a confirmed failure needs a fresh apply
		err = errTunUnavailable
	} else if got := res.TunState; res.TunEnabled == nil || got == nil || got.Device == "" ||
		got.Revision.ConfigHash != want.Revision.ConfigHash || !got.Revision.AppliedAt.Equal(want.Revision.AppliedAt) ||
		got.Table != want.Table || !slices.Equal(got.Addresses, want.Addresses) || !slices.Equal(got.Routes, want.Routes) {
		// The auto-assigned name can change, but never accept a reply
		// that quietly drops IPv6 or changes the route exclusions.
		a.tunOwner = nil
		a.publishTunCheck(c, errTunProbe)
		return context.Canceled
	} else {
		a.tunState = res.TunState
		err = a.checkLiveTun(res.TunState)
	}
	if !fence.current(a) || !a.sameTun(c, epoch) {
		return context.Canceled
	}
	a.publishTunCheck(c, err)
	// Let the mixed handler see the independently verified TUN result.
	mixedErr := a.noteReopenMixedLocked(c, res)
	if err != nil {
		a.retryTunListener(c, attempt)
	}
	return errors.Join(err, mixedErr)
}

// Recheck the exact listener before any destructive retry. Return false
// only when the same ready session really needs a fresh apply.
func (a *App) retryLiveTunLocked(fence tunFence, session context.Context, attempt int) bool {
	if a.stopCoreRetry != nil {
		return true
	}
	c, epoch := fence.client, fence.epoch
	a.applyMu.Lock()
	want, applied := a.tunState, a.snapshot().AppliedAt
	current := func() bool {
		s := a.snapshot()
		policy := a.runtimePolicyLocked(s, c, a.settings.Get().Tun.Enabled)
		return policy.checkTun && session.Err() == nil && fence.current(a) && a.sameTun(c, epoch) && a.tunState == want && !s.Tun && s.AppliedAt.Equal(applied)
	}
	if !current() {
		a.applyMu.Unlock()
		return true
	}
	a.applyMu.Unlock()
	var loss error
	if want != nil {
		loss = a.confirmTun(session, func() error { return a.checkLiveTun(want) })
	}
	// The helper probe may block while the user changes mode or profiles.
	// Only query it if a write could actually be necessary.
	usable := false
	if (want == nil || loss != nil) && !errors.Is(loss, errTunProbe) && session.Err() == nil && a.sameTun(c, epoch) {
		usable = a.checkService(a.ctx).Usable()
	}
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if !current() {
		return true
	}
	if want != nil && loss == nil {
		a.publishTunCheck(c, nil)
		return true
	}
	if !usable {
		a.retryTunListener(c, attempt)
		return true
	}
	if want == nil {
		return false
	}
	latest := a.checkLiveTun(want)
	if !current() {
		return true
	}
	if latest == nil {
		a.publishTunCheck(c, nil)
		return true
	}
	if !errors.Is(latest, loss) {
		a.retryTunListener(c, attempt)
		return true
	}
	if err := a.reopenTun(a.ctx, fence, attempt); errors.Is(err, errServiceRestartDeferred) {
		a.retryTunListener(c, attempt)
	}
	return true
}

func (a *App) publishTunCheck(c *coreapi.Client, err error) {
	warn, changed := false, false
	a.updateState(func(s *AppState) {
		if c != a.core.Client() || !s.Ready {
			return
		}
		warn = err != nil && s.Tun
		changed = s.Tun != (err == nil)
		s.Tun = err == nil
		if err != nil || s.MixedPort != 0 {
			s.ConfigError = errString(err)
		}
	})
	if changed {
		a.note(tunCode(err), err, 0, 0)
		a.applyWebRTC(a.settings.Get())
	}
	if warn {
		log.Printf("TUN: %v", err)
		a.notify(Notice{Level: "warning", Message: err.Error(), Page: "settings/network"})
	}
}
