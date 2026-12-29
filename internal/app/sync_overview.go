package app

import (
	"context"
	"log"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
)

// A quota response on an explicit backup or page refresh also applies to
// background sync. Success here does not prove uploads are allowed again.
func (s *syncer) recordDAV(reason string, eng *cloudsync.Engine) {
	requests, up, down := eng.Client.Traffic()
	log.Printf("WebDAV sync trigger=%s requests=%d uploaded_bytes=%d downloaded_bytes=%d", reason, requests, up, down)
	if at := eng.Client.RetryAt(); !at.IsZero() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if at.After(s.state.RetryAt) {
			next := *s.state
			next.RetryAt = at
			s.commitLocked(&next)
		}
	}
}

// The sync page can display the last verified manifest without re-downloading
// it separately for the device list and activity after every sync. A manual
// refresh can still list remote backups without syncing any local changes.
func (s *syncer) overview(ctx context.Context, refresh, first bool, previous []cloudsync.BackupInfo) (cloudsync.Manifest, []cloudsync.BackupInfo, error) {
	if err := s.enter(); err != nil {
		return cloudsync.Manifest{}, s.a.localBackups(), err
	}
	defer s.account.RUnlock()
	st := s.a.settings.Get().Sync
	s.mu.Lock()
	m := s.lastManifest
	limited := time.Now().Before(s.state.RetryAt)
	s.mu.Unlock()
	list := s.a.localBackups()
	if !s.configured() {
		return cloudsync.Manifest{}, list, nil
	}
	if !refresh && (!first || !autoSync(st) || limited) {
		for _, b := range previous {
			if b.Remote {
				list = append(list, b)
			}
		}
		return m, list, nil
	}
	eng, err := s.engine()
	if err != nil {
		return m, list, err
	}
	defer s.recordDAV("overview", eng)
	if refresh || m.Devices == nil {
		fresh, err := eng.Manifest(ctx)
		if err != nil {
			return m, list, err
		}
		m = fresh
		s.mu.Lock()
		if ctx.Err() == nil && s.state.KeyID == eng.Keys.ID && fresh.Seq >= s.lastManifest.Seq {
			s.lastManifest = fresh
		}
		s.mu.Unlock()
	}
	remote, err := eng.ListBackups(ctx)
	return m, append(list, remote...), err
}
