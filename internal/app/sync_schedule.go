package app

import (
	"context"
	"log"
	"slices"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/config"
)

const (
	autoSyncGap  = time.Minute
	syncDebounce = 10 * time.Second
)

func autoSync(st config.Sync) bool { return st.Enabled && st.IntervalMinutes > 0 }

// Each scheduler owns its timers and queue. Canceling it on a settings change
// also discards delayed triggers from the old account or automatic mode.
func (s *syncer) start() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.cancel, s.trigger = nil, nil
	st := s.a.settings.Get().Sync
	if s.stateErr != nil || !autoSync(st) {
		return nil
	}
	ctx, cancel := context.WithCancel(s.a.ctx)
	s.cancel = cancel
	s.trigger = make(chan string, 1)
	var initial chan struct{}
	if slices.Contains(st.Categories, "profiles") && s.hasCredentials() {
		initial = make(chan struct{})
	}
	go s.loop(ctx, s.trigger, time.Duration(st.IntervalMinutes)*time.Minute, initial)
	return initial
}

// Give cloud tombstones a chance to arrive before an automatic subscription
// refresh edits an old offline copy. This gate only delays the very first
// fetch; it never blocks startup, manual modes or long-offline devices.
func waitForInitialSync(ctx context.Context, initial <-chan struct{}) bool {
	if initial != nil {
		timer := time.NewTimer(20 * time.Second)
		defer timer.Stop()
		select {
		case <-initial:
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	return ctx.Err() == nil
}

func (s *syncer) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.cancel, s.trigger = nil, nil
}

func (s *syncer) restart() {
	s.start()
	s.broadcast()
}

// queueLocked coalesces simultaneous nudges and local changes. Every run
// checks both sides, regardless of which trigger arrived first.
func (s *syncer) queueLocked(reason string) {
	select {
	case s.trigger <- reason:
	default:
	}
}

func (s *syncer) nudged() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.a.settings.Get().Sync; autoSync(st) && st.Tailnet {
		s.queueLocked("tailnet")
	}
}

func (s *syncer) categoryChanged(category string) {
	if slices.Contains(s.a.settings.Get().Sync.Categories, category) {
		s.changed()
	}
}

func (s *syncer) changed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stateErr != nil {
		return
	}
	s.changes++
	s.status.Pending = true
	if st := s.a.settings.Get().Sync; autoSync(st) && st.OnChange {
		s.queueLocked("change")
	}
}

func (s *syncer) clearCacheLocked() {
	s.cache = cloudsync.ManifestCache{}
	s.lastManifest = cloudsync.Manifest{}
	s.cacheURL, s.cacheUser = "", ""
	s.names = nil
	s.failures, s.nextAuto = 0, time.Time{}
}

// Manual sync remains available. Failed early manual attempts must not
// shorten a server-imposed cooldown. The field is sealed with the sync state.
func (s *syncer) noteResultLocked(err error, retryAt time.Time) {
	if err == nil {
		s.failures = 0
		s.state.RetryAt = time.Time{}
	} else {
		s.failures = min(s.failures+1, 6)
	}
	if retryAt.After(s.state.RetryAt) {
		s.state.RetryAt = retryAt
	}
	s.nextAuto = time.Now().Add(min(autoSyncGap<<s.failures, 30*time.Minute))
}

func (s *syncer) autoAfterLocked() time.Time {
	after := s.nextAuto
	if s.state.RetryAt.After(after) {
		after = s.state.RetryAt
	}
	if gap := s.state.LastSync.Add(autoSyncGap); gap.After(after) {
		after = gap
	}
	return after
}

// One timer for startup, periodic checks, changes and tailnet notifications.
// A burst can advance a scheduled check but cannot postpone it indefinitely.
func (s *syncer) loop(ctx context.Context, trigger <-chan string, interval time.Duration, initial chan struct{}) {
	release := func() {
		if initial != nil {
			close(initial)
			initial = nil
		}
	}
	defer release() // canceled, disabled or switched account
	reason := "startup"
	due := time.Now().Add(8 * time.Second)
	timer := time.NewTimer(time.Until(due))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-trigger:
			when := time.Now()
			if event == "change" {
				when = when.Add(syncDebounce)
			}
			if when.Before(due) {
				reason, due = event, when
			}
		case <-timer.C:
			if ctx.Err() != nil {
				return
			}
			s.mu.Lock()
			allowed := s.autoAfterLocked()
			busy, pending := s.running, s.status.Pending
			s.mu.Unlock()
			switch {
			case busy:
				due = time.Now().Add(syncDebounce)
			case time.Now().Before(allowed):
				due = allowed
			default:
				if (reason != "change" || pending) && s.configured() {
					if _, err := s.runReason(ctx, reason); err != nil && ctx.Err() == nil {
						log.Printf("sync: %v", err)
					}
				}
				release()
				reason, due = "periodic", time.Now().Add(interval)
			}
		}
		timer.Reset(time.Until(due))
	}
}
