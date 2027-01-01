package app

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/usage"
)

func TestStatsUnreadableHistoryCannotReplaceVault(t *testing.T) {
	for _, cache := range []string{"missing", "old", "today"} {
		t.Run(cache, func(t *testing.T) {
			a, b, dav := peerApps(t)
			for _, peer := range []*App{a, b} {
				if _, _, err := peer.settings.Update(func(st *config.Settings) { st.Sync.Categories = []string{"stats"} }); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(a.dirs.Data, "usage.json")
			daily := filepath.Join(a.dirs.Data, "usage", "daily.json")
			a.usage = usage.Open(path)
			a.usage.Observe(coreapi.Connections{})
			a.usage.Observe(coreapi.Connections{DownloadTotal: 987654})
			if err := a.usage.Flush(); err != nil {
				t.Fatal(err)
			}
			syncPeer(t, a)
			syncPeer(t, b)
			id := a.syncer.deviceID()
			key := usagePrefix + id
			mirror := filepath.Join(b.remoteUsageDir(), id+".json")
			before, err := os.ReadFile(mirror)
			if err != nil || !bytes.Contains(before, []byte("987654")) {
				t.Fatal("initial history", err)
			}
			base := a.syncer.state.Base[key].Hash
			if err := os.Rename(path, path+".saved"); err != nil {
				t.Fatal(err)
			}
			// A directory yields a non-ENOENT read error on Windows and Unix.
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			switch cache {
			case "missing":
				if err := os.Remove(daily); err != nil {
					t.Fatal(err)
				}
			case "old":
				if err := os.WriteFile(daily, []byte(`{"Day":"2000-01-01","Top":60,"Updated":"2000-01-01T01:00:00Z","Usage":{"days":{}}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			prior, _ := os.ReadFile(daily)
			a.usage = usage.Open(path)
			a.usageOut = ownUsage{}
			a.syncer = newSyncer(a)
			a.usage.Observe(coreapi.Connections{})
			a.usage.Observe(coreapi.Connections{DownloadTotal: 1})
			puts := dav.puts.Load()
			r, err := a.syncer.run(t.Context())
			if err == nil || r.Partial || len(r.Pushed) > 0 || dav.puts.Load() != puts || newSyncer(a).state.Base[key].Hash != base {
				t.Errorf("unreadable history reached WebDAV: pushed=%v puts=%d err=%v", r.Pushed, dav.puts.Load()-puts, err)
			}
			after, readErr := os.ReadFile(daily)
			if !bytes.Equal(prior, after) || cache == "missing" && !os.IsNotExist(readErr) || a.usageOut.data != nil {
				t.Error("refilled snapshot from incomplete history")
			}
			syncPeer(t, b)
			if got, err := os.ReadFile(mirror); err != nil || !bytes.Equal(before, got) {
				t.Error("peer mirror changed", err)
			}
			if _, _, err := a.settings.Update(func(st *config.Settings) { st.Sync.Categories = []string{"profiles"} }); err != nil {
				t.Fatal(err)
			}
			putPeerItem(t, a, profiles.Profile{UID: "safe", Type: profiles.TypeLocal, Name: "safe"}, "good")
			if r := syncPeer(t, a); !slices.Contains(r.Pushed, itemPrefix+"safe") || a.syncer.state.Base[key].Hash != base {
				t.Fatal("unrelated category blocked or lost baseline", r)
			}
			if err := a.usage.Clear(); err == nil {
				t.Fatal("clear unexpectedly succeeded on an inaccessible path")
			}
			if _, _, err := a.usage.DailyCompact(60); err == nil {
				t.Fatal("failed clear released publication protection")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".saved", path); err != nil {
				t.Fatal(err)
			}
			a.usage = usage.Open(path)
			a.usageOut = ownUsage{}
			if _, _, err := a.settings.Update(func(st *config.Settings) { st.Sync.Categories = []string{"stats"} }); err != nil {
				t.Fatal(err)
			}
			if r := syncPeer(t, a); len(r.Conflicts) != 0 || !bytes.Contains(requireOwnUsage(t, a), []byte("987654")) {
				t.Fatal("healthy reopen did not recover", r)
			}
		})
	}
}

func TestStatsCachedEnvelopeChecksNewlyDiscoveredDamage(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "usage.json")
	a := &App{usage: usage.Open(path), syncer: &syncer{}}
	a.usage.Observe(coreapi.Connections{})
	a.usage.Observe(coreapi.Connections{DownloadTotal: 1234})
	if err := a.usage.Flush(); err != nil {
		t.Fatal(err)
	}
	before := requireOwnUsage(t, a)
	a.usage, a.usageOut = usage.Open(path), ownUsage{}
	if !bytes.Equal(before, requireOwnUsage(t, a)) {
		t.Fatal("failed to warm the envelope from today's snapshot")
	}
	files, err := filepath.Glob(filepath.Join(root, "usage", "flows", "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if err := os.WriteFile(files[0], []byte(`{"rows":`), 0600); err != nil {
		t.Fatal(err)
	}
	a.usage.Observe(coreapi.Connections{})
	a.usage.Observe(coreapi.Connections{DownloadTotal: 1})
	if data, _, err := a.ownUsageSnapshot(); err == nil || data != nil {
		t.Fatal("in-memory envelope hid damage")
	}
	if data, _, err := a.usage.DailyCompact(60); err == nil || data != nil {
		t.Fatal("disk cache hid damage")
	}
}

func TestStatsIncompleteHistoryCannotReplaceVault(t *testing.T) {
	for _, mode := range []string{"main", "partial-main", "disk-io", "disk-json", "resident-io", "resident-json", "partial-rows", "missing-flow", "missing-resident"} {
		t.Run(mode, func(t *testing.T) {
			a, b, dav := peerApps(t)
			for _, peer := range []*App{a, b} {
				if _, _, err := peer.settings.Update(func(st *config.Settings) { st.Sync.Categories = []string{"stats"} }); err != nil {
					t.Fatal(err)
				}
			}
			root := a.dirs.Data
			path := filepath.Join(root, "usage.json")
			daily := filepath.Join(root, "usage", "daily.json")
			reopen := func() {
				a.usage = usage.Open(path)
				a.usageOut = ownUsage{}
			}
			reopen()
			a.usage.Observe(coreapi.Connections{})
			a.usage.Observe(coreapi.Connections{DownloadTotal: 987654})
			if err := a.usage.Flush(); err != nil {
				t.Fatal(err)
			}
			read := func(p string) []byte {
				t.Helper()
				data, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			write := func(p string, data []byte) {
				t.Helper()
				if err := os.WriteFile(p, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			files, err := filepath.Glob(filepath.Join(root, "usage", "flows", "*.json"))
			if err != nil || len(files) != 1 {
				t.Fatal(files, err)
			}
			flow := files[0]
			mainData, flowData := read(path), read(flow)
			syncPeer(t, a)
			syncPeer(t, b)
			id := a.syncer.deviceID()
			mirror := filepath.Join(b.remoteUsageDir(), id+".json")
			before := read(mirror)
			if !bytes.Contains(before, []byte(`"flows"`)) || !bytes.Contains(before, []byte("987654")) {
				t.Fatal("missing initial detail")
			}
			base := a.syncer.state.Base[usagePrefix+id].Hash
			old := []byte(`{"Day":"2000-01-01","Top":60,"Updated":"2000-01-01T01:00:00Z","Usage":{"days":{}}}`)
			write(daily, old)
			switch mode {
			case "main":
				write(path, []byte(`{"days":`))
			case "partial-main":
				write(path, []byte(`{"days":{"bad":null,"`+time.Now().Format(time.DateOnly)+`":{"down":12}}}`))
			case "missing-flow", "missing-resident":
				if err := os.Remove(flow); err != nil {
					t.Fatal(err)
				}
			case "disk-io", "resident-io":
				if err := os.Remove(flow); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(flow, 0700); err != nil {
					t.Fatal(err)
				}
			case "partial-rows":
				write(flow, []byte(`{"rows":[["a","b","c","d","e","f",0,1,2],["truncated"]]}`))
			default:
				write(flow, []byte(`{"rows":`))
			}
			reopen()
			if mode == "resident-io" || mode == "resident-json" || mode == "partial-rows" || mode == "missing-resident" {
				a.usage.Observe(coreapi.Connections{})
				a.usage.Observe(coreapi.Connections{DownloadTotal: 1})
			}
			check := func() {
				t.Helper()
				puts := dav.puts.Load()
				r, err := a.syncer.run(t.Context())
				if err == nil || r.Partial || dav.puts.Load() != puts || a.usageOut.data != nil || !bytes.Equal(read(daily), old) || newSyncer(a).state.Base[usagePrefix+id].Hash != base {
					t.Errorf("incomplete snapshot: puts=%d pushed=%v err=%v", dav.puts.Load()-puts, r.Pushed, err)
				}
				syncPeer(t, b)
				if !bytes.Equal(before, read(mirror)) {
					t.Error("peer lost statistics")
				}
			}
			check()
			if err := a.usage.Flush(); err != nil && mode != "resident-io" && mode != "missing-resident" {
				t.Fatal(err)
			}
			reopen()
			check()
			if mode == "disk-io" || mode == "resident-io" {
				if err := os.Remove(flow); err != nil {
					t.Fatal(err)
				}
			}
			write(path, mainData)
			write(flow, flowData)
			reopen()
			if r := syncPeer(t, a); len(r.Conflicts) != 0 || !bytes.Contains(requireOwnUsage(t, a), []byte("987654")) {
				t.Fatal("restored history still blocked", r)
			}
		})
	}
}

// Each replacement is already waiting when its predecessor is canceled.
// Joining one waiter per round makes ownership deterministic without sleeps.
func TestProfileRetryIntentChainedHandoffs(t *testing.T) {
	a, _ := startupApp(t, nil)
	a.ready = make(chan struct{})
	close(a.ready)
	const attempts = 4
	started := make(chan int, attempts+1)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1))
		started <- n
		if n < attempts {
			<-r.Context().Done()
			return
		}
		_, _ = w.Write(syncSubscription("updated"))
	}))
	defer srv.Close()
	p := profiles.Profile{UID: "relay", Type: profiles.TypeRemote, Name: "feed", URL: srv.URL}
	putPeerItem(t, a, p, "before")
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	update := func(ctx context.Context) <-chan error {
		result := make(chan error, 1)
		go func() { _, err := (Profiles{a}).Update(ctx, p.UID, nil); result <- err }()
		return result
	}
	owner, cancel := context.WithCancel(ctx)
	defer cancel()
	done := update(owner)
	for attempt := 1; attempt <= attempts; attempt++ {
		select {
		case n := <-started:
			if n != attempt {
				t.Fatal("unexpected request", n)
			}
		case <-ctx.Done():
			t.Fatal("stuck transferring ownership", attempt)
		}
		if attempt == attempts {
			break
		}
		next, cancelNext := context.WithCancel(ctx)
		defer cancelNext()
		waiter := &joiningContext{Context: next, waiting: make(chan struct{})}
		joined := update(waiter)
		select {
		case <-waiter.waiting:
		case <-ctx.Done():
			t.Fatal("waiter not registered", attempt)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal("owner did not cancel", attempt, err)
		}
		cancel, done = cancelNext, joined
	}
	if err := <-done; err != nil || calls.Load() != attempts {
		t.Fatal("last handoff failed", err, calls.Load())
	}
	if body, err := a.profiles.Content(p.UID); err != nil || !bytes.Equal(body, syncSubscription("updated")) {
		t.Fatal("final content missing", err)
	}
	// A new call after the last owner finishes must start a fresh download.
	if _, err := a.profiles.Update(ctx, p.UID, nil); err != nil || calls.Load() != attempts+1 {
		t.Fatal("old flight still active", err, calls.Load())
	}
}

func TestProfileRetryIntentAfterOwnerStops(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline", "edited", "failure"} {
		t.Run(mode, func(t *testing.T) {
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
					select {
					case <-r.Context().Done():
					case <-release:
						w.WriteHeader(http.StatusServiceUnavailable)
					}
					return
				}
				_, _ = w.Write(syncSubscription("new"))
			}))
			defer srv.Close()
			p := profiles.Profile{UID: "waiting", Type: profiles.TypeRemote, Name: "feed", URL: srv.URL}
			putPeerItem(t, a, p, "original")
			if err := a.profiles.SetCurrent(p.UID); err != nil {
				t.Fatal(err)
			}
			limit := 5 * time.Second
			if mode == "deadline" {
				limit = 500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			owner := make(chan error, 1)
			go func() { _, err := a.profiles.Update(ctx, p.UID, nil); owner <- err }()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("owner did not start")
			}
			const n = 4
			manual := make(chan error, n)
			for range n {
				waiter := &joiningContext{Context: t.Context(), waiting: make(chan struct{})}
				go func() { _, err := (Profiles{a}).Update(waiter, p.UID, nil); manual <- err }()
				select {
				case <-waiter.waiting:
				case <-time.After(2 * time.Second):
					t.Fatal("manual refresh did not join")
				}
			}
			switch mode {
			case "edited":
				if err := a.profiles.SetContent(p.UID, syncSubscription("edit")); err != nil {
					t.Fatal(err)
				}
				cancel()
			case "cancel":
				cancel()
			case "failure":
				close(release)
			}
			err := <-owner
			if err == nil || mode != "failure" && !errors.Is(err, ctx.Err()) {
				t.Fatal("wrong owner result", err)
			}
			success := mode == "cancel" || mode == "deadline"
			for range n {
				select {
				case err := <-manual:
					if (err == nil) != success {
						t.Errorf("manual refresh: %v", err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("waiter stuck")
				}
			}
			a.reapply.Lock()
			defer a.reapply.Unlock()
			if a.reapply.timer != nil {
				a.reapply.timer.Stop()
			}
			if success && (calls.Load() != 2 || !a.reapply.explicit || !a.reapply.profile) {
				t.Fatal("lost manual retry or multiplied downloads", calls.Load())
			}
			if !success && (calls.Load() != 1 || a.reapply.explicit) {
				t.Fatal("retried an edit or genuine failure", calls.Load())
			}
			if mode == "edited" {
				if body, err := a.profiles.Content(p.UID); err != nil || !bytes.Equal(body, syncSubscription("edit")) {
					t.Fatal("overwrote edit", err)
				}
			}
		})
	}
}
