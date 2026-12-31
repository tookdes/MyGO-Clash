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
	"net/http"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
)

// Only retain the identity of an outstanding write. The configuration may
// contain credentials and must be regenerated from current preferences.
type applyRecovery struct {
	client      *coreapi.Client
	epoch       uint64
	id          string
	fingerprint [32]byte
	delay       time.Duration
	timer       *time.Timer
}

func fingerprint(req coreapi.ApplyRequest) [32]byte {
	sum := sha256.Sum256([]byte(req.Config))
	req.ID, req.Config = "", hex.EncodeToString(sum[:])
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

// Called under applyMu. One pending retry per app, superseded by any
// newer apply. In particular, never restore the previous profile's YAML.
func (a *App) scheduleApplyRecovery(p *applyRecovery) {
	if a.stopping() || a.core.Control() != p.client || p.epoch != a.tunEpoch.Load() {
		return
	}
	p.delay = min(time.Minute, max(3*time.Second, p.delay*2))
	a.applyRetry = p
	p.timer = time.AfterFunc(p.delay, func() {
		ctx, cancel := context.WithTimeout(a.ctx, 3*time.Minute)
		defer cancel()
		if err := a.runApply(ctx, nil, false, nil, 0, p); err != nil && !errors.Is(err, context.Canceled) {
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
