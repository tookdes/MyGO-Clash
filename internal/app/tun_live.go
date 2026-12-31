package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

var errTunProbe = errors.New("cannot verify the TUN interface")

func (a *App) checkLiveTun(want *coreapi.TunState) error {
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

// Periodic verification is local only. Require two observations of a
// missing device/route; an OS query error alone never forces a reopen.
func (a *App) watchTun(session context.Context, c *coreapi.Client) {
	if !a.core.State().Privileged {
		return
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-session.Done():
			return
		case <-tick.C:
		}
		if !a.snapshot().Tun {
			continue
		}
		epoch := a.tunEpoch.Load()
		a.applyMu.Lock()
		want := a.tunState
		active := want != nil && a.tunOwner == c && session.Err() == nil
		a.applyMu.Unlock()
		if !active {
			continue
		}
		if err := a.checkLiveTun(want); err == nil || errors.Is(err, errTunProbe) {
			continue
		}
		select {
		case <-session.Done():
			return
		case <-a.ctx.Done():
			return
		case <-time.After(time.Second):
		}
		a.startMu.Lock()
		if session.Err() == nil && a.stopCoreRetry == nil && a.snapshot().Tun {
			_ = a.recoverLiveTunLocked(c, epoch, false)
		}
		a.startMu.Unlock()
	}
}

// The wake timer may have expired while BeginSwitch hid Client(). Wait for
// that apply first. A live mixed listener survives even if service IPC is
// temporarily unavailable; do not keep advertising a lost TUN as healthy.
func (a *App) recoverLiveTunLocked(c *coreapi.Client, epoch uint64, wake bool) error {
	a.applyMu.Lock()
	if !a.sameTun(c, epoch) {
		a.applyMu.Unlock()
		return context.Canceled
	}
	want := a.tunState
	if want == nil || a.tunOwner != c {
		// Older services do not implement the revision-bound operation.
		// A deferred restart cannot confirm that the pre-sleep TUN survived.
		previous := a.snapshot()
		a.applyMu.Unlock()
		if !wake {
			return context.Canceled
		}
		err := a.startCoreLocked(a.ctx)
		if errors.Is(err, errServiceRestartDeferred) && previous.Tun {
			a.applyMu.Lock()
			if a.sameTun(c, epoch) && a.snapshot().AppliedAt.Equal(previous.AppliedAt) {
				a.publishTunCheck(c, errTunProbe)
			}
			a.applyMu.Unlock()
		}
		return err
	}
	err := a.checkLiveTun(want)
	if !a.sameTun(c, epoch) {
		a.applyMu.Unlock()
		return context.Canceled
	}
	if !wake && (err == nil || errors.Is(err, errTunProbe)) {
		a.applyMu.Unlock()
		return err
	}
	if err != nil {
		a.publishTunCheck(c, err)
	}
	a.applyMu.Unlock()
	// Wake also repairs DNS and other device state not visible in a route
	// snapshot. Never replace the process just to refresh one interface.
	return a.startWithRecoveryLocked(a.ctx, a.coreRestartIntent, a.launcher, func(ctx context.Context, plan coreLaunchPlan) error {
		a.applyMu.Lock()
		defer a.applyMu.Unlock()
		if !a.sameTun(c, epoch) || a.tunOwner != c || a.tunState != want {
			return context.Canceled
		}
		if !plan.serviceReady {
			return errServiceRestartDeferred
		}
		return a.reopenTun(ctx, c, epoch, 0)
	})
}

// Called under startMu then applyMu. A transient IPC loss is not authority
// to kill a process or to label an unconfirmed reopen successful.
func (a *App) reopenTun(ctx context.Context, c *coreapi.Client, epoch uint64, attempt int) error {
	want := a.tunState
	job, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := c.ReopenTun(job, want.Revision)
	if !a.sameTun(c, epoch) {
		return context.Canceled
	}
	if err != nil {
		a.publishTunCheck(c, err)
		var api *coreapi.APIError
		if errors.As(err, &api) && api.Status >= 400 && api.Status < 500 {
			return err
		}
		return errServiceRestartDeferred
	}
	for _, warning := range res.Warnings {
		a.notify(Notice{Level: "warning", Message: warning, Page: "settings/network"})
	}
	if res.MixedError != "" || res.MixedPort != a.snapshot().MixedPort || res.MixedPort <= 0 {
		err = errors.New("mixed listener changed during TUN recovery")
		if res.MixedError != "" {
			err = errors.New(res.MixedError)
		}
		if a.core.Configured(c, err) && a.applyRetry == nil {
			a.scheduleApplyRecovery(&applyRecovery{client: c, epoch: epoch})
		}
		return err
	}
	if res.TunEnabled == nil || !*res.TunEnabled || res.TunState == nil {
		a.tunState = nil // the next retry needs a full apply
		err = errTunUnavailable
	} else if res.TunState.Revision.ConfigHash != want.Revision.ConfigHash || !res.TunState.Revision.AppliedAt.Equal(want.Revision.AppliedAt) {
		a.publishTunCheck(c, errTunProbe)
		return context.Canceled
	} else {
		a.tunState = res.TunState
		err = a.checkLiveTun(res.TunState)
	}
	a.publishTunCheck(c, err)
	if err != nil {
		a.retryTunListener(c, attempt)
	}
	return err
}

// A successful create can precede OS address/route propagation. Check
// again before disturbing the interface, especially after a resume.
func (a *App) retryLiveTunLocked(c *coreapi.Client, session context.Context, attempt int) bool {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if a.tunOwner != c || a.tunState == nil {
		return false
	}
	epoch := a.tunEpoch.Load()
	if session.Err() != nil || !a.sameTun(c, epoch) || a.snapshot().Tun {
		return true
	}
	err := a.checkLiveTun(a.tunState)
	if session.Err() != nil || !a.sameTun(c, epoch) {
		return true
	}
	if err == nil {
		a.publishTunCheck(c, nil)
		return true
	}
	if errors.Is(err, errTunProbe) || !a.checkService(a.ctx).Usable() {
		a.retryTunListener(c, attempt)
		return true
	}
	if session.Err() == nil && a.sameTun(c, epoch) {
		if err := a.reopenTun(a.ctx, c, epoch, attempt); errors.Is(err, errServiceRestartDeferred) {
			a.retryTunListener(c, attempt)
		}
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
		s.Tun, s.ConfigError = err == nil, errString(err)
	})
	if changed {
		a.applyWebRTC(a.settings.Get())
	}
	if warn {
		log.Printf("TUN: %v", err)
		a.notify(Notice{Level: "warning", Message: err.Error(), Page: "settings/network"})
	}
}
