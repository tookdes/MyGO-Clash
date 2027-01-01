package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/usage"
)

func TestStatsImportRefreshesOutgoingSnapshot(t *testing.T) {
	a, _ := newSyncTestApp(t)
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Sync.Categories = []string{"stats"}; s.Sync.OnChange = false }); err != nil {
		t.Fatal(err)
	}
	before := requireOwnUsage(t, a)
	generation := a.syncer.changes
	other := usage.Open(filepath.Join(t.TempDir(), "usage.json"))
	other.Observe(coreapi.Connections{})
	other.Observe(coreapi.Connections{DownloadTotal: 76543})
	if n, err := (Stats{a}).importData(other.Export("", "", "here")); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	after := requireOwnUsage(t, a)
	if bytes.Equal(before, after) || !bytes.Contains(after, []byte("76543")) || a.syncer.changes != generation+1 || !a.syncer.status.Pending {
		t.Fatal("stale import or missing sync signal")
	}
	if _, err := (Stats{a}).importData([]byte(`{}`)); err == nil || !bytes.Equal(after, requireOwnUsage(t, a)) || a.syncer.changes != generation+1 {
		t.Fatal("invalid import changed outgoing state")
	}
}

func TestRemoteUsageRejectOversizeBeforeRead(t *testing.T) {
	a, ids := newStatsTestApp(t, 1, 1, 1)
	path := filepath.Join(a.remoteUsageDir(), ids[0]+".json")
	if err := os.Truncate(path, maxCachedRemoteBytes+1); err != nil {
		t.Fatal(err)
	}
	var reads int
	a.usageRemote.read = func(io.Reader) ([]byte, error) { reads++; return nil, errors.New("oversized") }
	for range 2 {
		if len(a.remoteUsage()) != 0 {
			t.Fatal("oversize loaded")
		}
	}
	if reads != 0 {
		t.Fatalf("oversize file read %d times", reads)
	}
}

func TestStatsDeviceRefreshAfterSync(t *testing.T) {
	a := newDashTestApp(t)
	a.dirs.Sync = t.TempDir()
	m := &mainUI{a: a, page: "stats", st: config.Defaults()}
	m.ensure()
	m.stats.queryFn = func(context.Context, usage.StatsQuery) (usage.StatsReport, error) { return usage.StatsReport{}, nil }
	tt := dialogTester(m, m.statsView)
	defer tt.Close()
	wait := func(n int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			tt.Frame()
			if len(m.stats.devices.Peek()) == n {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("devices: got %d want %d", len(m.stats.devices.Peek()), n)
	}
	wait(1)
	if err := a.writeRemoteUsage("peer", buildRemoteDeviceEnvelope(t, "peer", "linux", 1, 1, time.Now())); err != nil {
		t.Fatal(err)
	}
	m.sySig.Set(SyncStatus{LastSync: time.Now()})
	wait(2)
	m.stats.picked.Set([]string{"peer"})
	tt.Frame()
	if err := a.writeRemoteUsage("peer", nil); err != nil {
		t.Fatal(err)
	}
	m.sySig.Set(SyncStatus{LastSync: time.Now().Add(time.Hour)})
	wait(1)
	if len(m.stats.picked.Peek()) != 0 {
		t.Fatal("stuck on removed device")
	}
}

// A waiter signals only when it is actually selecting on cancellation.
type joiningContext struct {
	context.Context
	checks  atomic.Int32
	waiting chan struct{}
}

func (c *joiningContext) Done() <-chan struct{} {
	// The service first selects in waitReady, then in Manager.Update.
	if c.checks.Add(1) == 2 {
		close(c.waiting)
	}
	return c.Context.Done()
}

func TestProfileRetryIntentDuringUpdate(t *testing.T) {
	a, _ := startupApp(t, nil)
	a.ready = make(chan struct{})
	close(a.ready)
	a.applyRetry = &applyRecovery{timer: time.AfterFunc(time.Hour, func() {})}
	defer a.applyRetry.timer.Stop()
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
			_, _ = w.Write(syncSubscription("ok"))
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	p := profiles.Profile{UID: "joined", Type: profiles.TypeRemote, Name: "one", URL: srv.URL}
	putPeerItem(t, a, p, "ok")
	if err := a.profiles.SetCurrent(p.UID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _, err := a.profiles.Update(ctx, p.UID, nil); done <- err }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("scheduled request not started")
	}
	forced := true
	if _, err := a.profiles.Update(t.Context(), p.UID, &forced); err == nil {
		t.Fatal("forced proxy request joined direct transfer")
	}
	abandoned, stop := context.WithCancel(t.Context())
	stop()
	if _, err := a.profiles.Update(abandoned, p.UID, nil); !errors.Is(err, context.Canceled) {
		t.Error("canceled waiter", err)
	}
	waiter := &joiningContext{Context: t.Context(), waiting: make(chan struct{})}
	manual := make(chan error, 1)
	go func() { _, err := (Profiles{a}).Update(waiter, p.UID, nil); manual <- err }()
	select {
	case <-waiter.waiting:
	case err := <-manual:
		t.Fatal("manual attempt failed before completion", err)
	case <-time.After(3 * time.Second):
		t.Fatal("manual did not join")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-manual; err != nil {
		t.Fatal(err)
	}
	a.reapply.Lock()
	defer a.reapply.Unlock()
	if a.reapply.timer != nil {
		a.reapply.timer.Stop()
	}
	if !a.reapply.explicit || !a.reapply.profile || calls.Load() != 1 {
		t.Fatal("lost retry or repeated download", calls.Load())
	}
}
