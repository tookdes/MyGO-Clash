package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

func TestInactiveRefreshSyncIsolation(t *testing.T) {
	for _, action := range []string{"rename", "replace", "delete", "manual edit", "activate"} {
		t.Run(action, func(t *testing.T) {
			a, _ := newSyncTestApp(t)
			b, _ := newSyncTestApp(t)
			if _, _, err := b.settings.Update(func(st *config.Settings) { st.Sync.URL = a.settings.Get().Sync.URL; st.Sync.ConflictPolicy = "ask" }); err != nil {
				t.Fatal(err)
			}
			keys, err := a.syncer.keys()
			if err != nil {
				t.Fatal(err)
			}
			if err := b.syncer.keepKeys(keys); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(syncSubscription("pending")) }))
			defer srv.Close()
			ctx := t.Context()
			run := func(d *App) {
				t.Helper()
				r, err := d.syncer.run(ctx)
				if err != nil || len(r.Conflicts) != 0 {
					t.Fatalf("sync: %+v %v", r, err)
				}
			}
			put := func(d *App, p profiles.Profile, body string) {
				t.Helper()
				if err := d.profiles.UpsertItem(&p, p.UID, syncSubscription(body)); err != nil {
					t.Fatal(err)
				}
			}
			p := profiles.Profile{UID: "spare", Type: profiles.TypeRemote, Name: "spare", URL: srv.URL}
			put(a, profiles.Profile{UID: "main", Type: profiles.TypeLocal, Name: "main"}, "main")
			put(a, p, "accepted")
			if err := a.profiles.SetCurrent("main"); err != nil {
				t.Fatal(err)
			}
			run(a)
			run(b)
			if _, err := a.profiles.Update(ctx, p.UID, nil); err != nil {
				t.Fatal(err)
			}
			// A never-published third subscription must not block ordering,
			// be sent itself, or appear as a dangling reference in order.
			extra, err := a.profiles.Create(ctx, profiles.NewProfile{Type: profiles.TypeRemote, URL: srv.URL + "/other"})
			if err != nil {
				t.Fatal(err)
			}
			if err := a.profiles.Reorder([]string{extra.UID, "spare", "main"}); err != nil {
				t.Fatal(err)
			}
			run(a)
			run(b)
			items := b.profiles.List().Items
			if len(items) < 2 || items[0].UID != "spare" || items[1].UID != "main" || slices.ContainsFunc(items, func(q profiles.Profile) bool { return q.UID == extra.UID }) {
				t.Fatal("unpublished item froze or leaked into ordering", items)
			}
			data, err := b.profiles.Content("spare")
			if err != nil || !bytes.Equal(data, syncSubscription("accepted")) {
				t.Fatal("pending download leaked", err)
			}
			check := func(d *App, body string, held bool) {
				t.Helper()
				raw, err := d.profiles.Content("spare")
				if err != nil || !bytes.Equal(raw, syncSubscription(body)) {
					t.Fatal("wrong body", err)
				}
				_, h, err := d.profiles.ExportForSync()
				if err != nil || slices.Contains(h, "spare") != held {
					t.Fatal("wrong quarantine", h, err)
				}
			}
			if action == "activate" || action == "manual edit" {
				eng, err := a.syncer.engine()
				if err != nil {
					t.Fatal(err)
				}
				defer eng.Client.CloseIdleConnections()
				if _, err = eng.Source.Snapshot(ctx); err != nil {
					t.Fatal(err)
				}
				if action == "activate" {
					err = a.profiles.SetCurrent("spare")
				} else {
					err = a.profiles.SetContent("spare", syncSubscription("manual"))
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := eng.Source.Apply(ctx, map[string][]byte{itemPrefix + "spare": nil}); err == nil {
					t.Fatal("stale tombstone applied")
				}
				return
			}
			if action == "delete" {
				if err := b.profiles.Delete("spare"); err != nil {
					t.Fatal(err)
				}
			} else {
				p.Name = "updated"
				body := "accepted"
				if action == "replace" {
					body = "replacement"
				}
				put(b, p, body)
			}
			run(b)
			a.syncer = newSyncer(a)
			run(a)
			if action == "delete" {
				if _, err := a.profiles.Get("spare"); err == nil || !a.syncer.state.Base[itemPrefix+"spare"].Deleted {
					t.Fatal("tombstone blocked")
				}
				return
			}
			got, err := a.profiles.Get("spare")
			if err != nil || got.Name != "updated" {
				t.Fatal("remote metadata blocked", err)
			}
			if action == "replace" {
				check(a, "replacement", false)
			} else {
				check(a, "pending", true)
				run(a)
				var it itemFile
				if json.Unmarshal(a.syncer.state.BaseData[itemPrefix+"spare"], &it) != nil || !bytes.Equal(it.Content, syncSubscription("accepted")) {
					t.Fatal("pending bytes published after rename")
				}
			}
		})
	}
}
