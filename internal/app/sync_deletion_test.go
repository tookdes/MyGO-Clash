package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

func TestSubscriptionDeleteVersusRefresh(t *testing.T) {
	for _, change := range []string{"metadata", "body", "name"} {
		t.Run(change, func(t *testing.T) {
			a, _ := newSyncTestApp(t)
			b, _ := newSyncTestApp(t)
			if _, _, err := b.settings.Update(func(st *config.Settings) {
				st.Sync.URL, st.Sync.ConflictPolicy = a.settings.Get().Sync.URL, "ask"
			}); err != nil {
				t.Fatal(err)
			}
			keys, err := a.syncer.keys()
			if err != nil {
				t.Fatal(err)
			}
			if err := b.syncer.keepKeys(keys); err != nil {
				t.Fatal(err)
			}
			p := profiles.Profile{UID: "demo", Name: "demo", Type: profiles.TypeRemote, URL: "https://example.invalid/sub", Updated: 10}
			put := func(device *App, body string) {
				t.Helper()
				if err := device.profiles.UpsertItem(&p, p.UID, syncSubscription(body)); err != nil {
					t.Fatal(err)
				}
			}
			run := func(device *App) cloudsync.Report {
				t.Helper()
				r, err := device.syncer.run(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			// Open stamps the three templates independently on each device.
			// Force a second boundary without sleeping or changing their bodies.
			for _, uid := range []string{profiles.GlobalMerge, profiles.GlobalRules, profiles.GlobalScript} {
				g, err := a.profiles.Get(uid)
				if err != nil {
					t.Fatal(err)
				}
				body, err := b.profiles.Content(uid)
				if err != nil {
					t.Fatal(err)
				}
				g.Updated++
				if err := b.profiles.UpsertItem(&g, uid, body); err != nil {
					t.Fatal(err)
				}
			}
			put(a, "base")
			put(b, "base")
			run(a)
			if r := run(b); len(r.Conflicts) != 0 {
				t.Fatalf("initial sync: %+v", r)
			}
			if r := run(b); len(r.Conflicts)+len(r.Pushed)+len(r.Pulled)+len(r.Merged) != 0 {
				t.Fatalf("bootstrap timestamps did not converge: %+v", r)
			}
			if err := a.profiles.DeleteFromSync(p.UID); err != nil {
				t.Fatal(err)
			}
			run(a)
			p.Updated++
			p.Usage = &profiles.Usage{Download: 200}
			body := "base"
			if change == "name" {
				p.Name = "user edit"
			} else if change == "body" {
				body = "new"
			}
			put(b, body)
			r := run(b)
			_, err = b.profiles.Get(p.UID)
			if change == "metadata" {
				if err == nil || len(r.Conflicts) != 0 {
					t.Fatalf("fetch metadata blocked deletion: %+v", r)
				}
			} else if err != nil || len(r.Conflicts) != 1 || !r.Conflicts[0].RemoteDeleted {
				t.Fatalf("silently resolved changed subscription: %+v, %v", r, err)
			}
			run(a)
			if _, err := a.profiles.Get(p.UID); err == nil {
				t.Fatal("resurrected deleted subscription")
			}
		})
	}
}

func TestRemoveDeviceWithStatsDisabled(t *testing.T) {
	a, _ := newSyncTestApp(t)
	if _, err := a.syncer.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(a.remoteUsageDir(), 0700); err != nil {
		t.Fatal(err)
	}
	mirror := filepath.Join(a.remoteUsageDir(), "old.json")
	if err := os.WriteFile(mirror, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (Sync{a}).RemoveDevices(t.Context(), []string{"old"}, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mirror); !os.IsNotExist(err) || !newSyncer(a).state.Base[usagePrefix+"old"].Deleted {
		t.Fatal("disabled stats retained a mirror or lost its tombstone", err)
	}
}
