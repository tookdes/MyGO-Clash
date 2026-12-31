package app

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// Do not turn one slow accept after sleep into a disruption. Old services
// don't advertise this capability, so no probe is sent to an unverified port.
func (a *App) watchMixed(session context.Context, c *coreapi.Client) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-session.Done():
			return
		case <-a.ctx.Done():
			return
		case <-tick.C:
		}
		if !a.applyMu.TryLock() {
			continue
		}
		id, port := a.mixedID, a.snapshot().MixedPort
		a.applyMu.Unlock()
		if id == "" || session.Err() != nil || coreapi.ProbeMixed(session, port) == nil {
			continue
		}
		select {
		case <-session.Done():
			return
		case <-a.ctx.Done():
			return
		case <-time.After(time.Second):
		}
		if coreapi.ProbeMixed(session, port) != nil {
			a.repairMixed(session, c, id)
		}
	}
}

func (a *App) repairMixed(session context.Context, c *coreapi.Client, id string) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if session.Err() != nil || a.core.Client() != c || a.mixedID != id || id == "" || a.stopping() {
		return
	}
	ctx, cancel := context.WithTimeout(session, 5*time.Second)
	defer cancel()
	err := c.RepairMixed(ctx, id)
	var api *coreapi.APIError
	// Lost IPC is not proof that the proxy is gone. Only the same core's
	// explicit failure revokes readiness and schedules a full restore.
	if !errors.As(err, &api) || api.Status != http.StatusServiceUnavailable || session.Err() != nil || a.core.Client() != c {
		return
	}
	if a.core.Configured(c, err) {
		a.updateState(func(s *AppState) { s.ConfigError = err.Error() })
		if a.applyRetry == nil {
			a.scheduleApplyRecovery(&applyRecovery{client: c, epoch: a.tunEpoch.Load()})
		}
	}
}
