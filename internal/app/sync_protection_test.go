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
