package cloudsync

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

type lease struct {
	Token   string    `json:"token"`
	Device  string    `json:"device"`
	Expires time.Time `json:"expires"`
}

// Bound the whole critical section, not each of its many DAV requests.
// Leave a full request timeout between local cancellation and takeover.
const leaseWork = 5 * time.Minute

type heldLease struct {
	ctx        context.Context
	cancel     context.CancelFunc
	client     *webdav.Client
	path       string
	data       []byte
	expiry     time.Time
	serverTime time.Time
}

func (l *heldLease) check() error {
	got, _, now, err := l.client.GetWithDate(l.ctx, l.path, 64<<10)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, l.data) || now.IsZero() || !now.Before(l.expiry.Add(-time.Minute)) {
		return errors.New("lost the vault's lease")
	}
	l.serverTime = now
	return nil
}

func (l *heldLease) release() {
	l.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, tag, now, err := l.client.GetWithDate(ctx, l.path, 64<<10)
	if err == nil && bytes.Equal(got, l.data) && !now.IsZero() && now.Add(5*time.Second).Before(l.expiry) {
		_ = l.client.Delete(ctx, l.path, webdav.StrongETag(tag))
	}
}

// Use DAV's Date even for the initial 404. A fast device may not steal a
// live lease, and a missing or malformed timestamp isn't evidence of expiry.
func (e *Engine) lock(ctx context.Context) (*heldLease, error) {
	p := e.p("lock.json")
	for i := 0; i < 4; i++ {
		start := time.Now()
		got, tag, now, err := e.Client.GetWithDate(ctx, p, 64<<10)
		if err != nil && !errors.Is(err, webdav.ErrNotFound) {
			return nil, err
		}
		// Some DAV gateways omit Date on errors. Only for creation, take
		// another sample from an existing file in this vault. Ownership,
		// expiry and release still require Date on the lock itself.
		if now.IsZero() && errors.Is(err, webdav.ErrNotFound) {
			_, _, sample, sampleErr := e.Client.GetWithDate(ctx, e.p("vault.json"), maxVaultBytes)
			if sampleErr != nil {
				return nil, sampleErr
			}
			now = sample
		}
		if now.IsZero() {
			return nil, errors.New("cannot establish the server time for the vault's lease")
		}
		if err == nil {
			var old lease
			if json.Unmarshal(got, &old) != nil || old.Token == "" || old.Expires.IsZero() {
				return nil, errors.New("invalid vault lease")
			}
			if now.After(old.Expires) {
				// A server without strong validators can't condition DELETE.
				// Check the exact token again before attempting stale cleanup.
				if webdav.StrongETag(tag) == "" {
					cur, _, err := e.Client.GetLimited(ctx, p, 64<<10)
					if errors.Is(err, webdav.ErrNotFound) || (err == nil && !bytes.Equal(cur, got)) {
						continue
					}
					if err != nil {
						return nil, err
					}
				}
				if err := e.Client.Delete(ctx, p, webdav.StrongETag(tag)); err != nil && !errors.Is(err, webdav.ErrPrecondition) {
					return nil, err
				}
				continue
			}
		} else {
			expiry := now.Add(leaseWork + time.Minute)
			data, _ := json.Marshal(lease{Token: rand.Text(), Device: e.State.DeviceID, Expires: expiry})
			work, cancel := context.WithDeadline(ctx, start.Add(leaseWork))
			_, err = e.Client.Put(work, p, data, webdav.Condition{IfNoneMatch: true})
			if err == nil {
				l := &heldLease{ctx: work, cancel: cancel, client: e.Client, path: p, data: data, expiry: expiry}
				if err = l.check(); err == nil {
					return l, nil
				}
			}
			cancel()
			if !errors.Is(err, webdav.ErrPrecondition) {
				return nil, err
			}
		}
		if i < 3 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(i+1) * 100 * time.Millisecond):
			}
		}
	}
	return nil, errors.New("another device holds the vault's lock")
}
