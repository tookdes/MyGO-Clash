package app

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

func peerApps(t *testing.T) (*App, *App, *testDAV) {
	t.Helper()
	a, dav := newSyncTestApp(t)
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
	return a, b, dav
}
func putPeerItem(t *testing.T, d *App, p profiles.Profile, body string) {
	t.Helper()
	if err := d.profiles.UpsertItem(&p, p.UID, syncSubscription(body)); err != nil {
		t.Fatal(err)
	}
}
func syncPeer(t *testing.T, d *App) cloudsync.Report {
	t.Helper()
	r, err := d.syncer.run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSameURLWireWinner(t *testing.T) {
	for _, mode := range []string{"metadata", "projected", "held", "new held", "tie"} {
		t.Run(mode, func(t *testing.T) {
			a, b, _ := peerApps(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(syncSubscription("candidate")) }))
			defer srv.Close()
			first := profiles.Profile{UID: "old", Type: profiles.TypeRemote, Name: "one", URL: srv.URL, Updated: 1000}
			second := first
			second.UID, second.Name, second.Updated = "new", "two", 2000
			if mode == "tie" {
				second.Updated = 1000
			}
			for _, d := range []*App{a, b} {
				putPeerItem(t, d, profiles.Profile{UID: "main", Name: "main", Type: profiles.TypeLocal}, "main")
				if err := d.profiles.SetCurrent("main"); err != nil {
					t.Fatal(err)
				}
			}
			putPeerItem(t, a, first, "first")
			putPeerItem(t, b, second, "second")
			if mode != "new held" {
				syncPeer(t, a)
			}
			switch mode {
			case "projected":
				if _, err := a.profiles.Update(t.Context(), first.UID, nil); err != nil {
					t.Fatal(err)
				}
			case "held", "new held":
				if err := a.profiles.SetContent(first.UID, syncSubscription("private")); err != nil {
					t.Fatal(err)
				}
			default:
				first.Updated = 3000
				putPeerItem(t, a, first, "first")
				if err := a.profiles.SetCurrent(first.UID); err != nil {
					t.Fatal(err)
				}
			}
			for range 4 {
				syncPeer(t, b)
				syncPeer(t, a)
				a.syncer = newSyncer(a)
				b.syncer = newSyncer(b)
			}
			for _, d := range []*App{a, b} {
				dups := d.profiles.SameURL(srv.URL, "")
				if len(dups) != 1 {
					t.Fatalf("%s: expected one surviving subscription, got %d", mode, len(dups))
				}
				if d == a && (mode == "held" || mode == "new held") {
					data, err := a.profiles.Content(first.UID)
					if err != nil || !bytes.Equal(data, syncSubscription("private")) {
						t.Fatal("local edit lost", err)
					}
					continue
				}
				if dups[0].UID != "new" {
					t.Fatal("local fetch timestamp outranked the wire version", dups[0].UID)
				}
			}
			if mode == "metadata" || mode == "tie" {
				if cur, ok := a.profiles.Current(); !ok || cur.UID != "new" {
					t.Fatal("switched away from the active subscription", cur.UID)
				}
			}
			syncPeer(t, b)
			m := b.syncer.lastManifest.Entries
			if en, ok := m[itemPrefix+"new"]; !ok || en.Deleted {
				t.Fatal("winner deleted from vault")
			}
			if en, ok := m[itemPrefix+"old"]; ok && !en.Deleted {
				t.Fatal("duplicate did not converge")
			}
		})
	}
}

func TestProjectedConflictIdentity(t *testing.T) {
	a, b, dav := peerApps(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(syncSubscription("candidate")) }))
	defer srv.Close()
	p := profiles.Profile{UID: "spare", Type: profiles.TypeRemote, Name: "original", URL: srv.URL, Updated: 1000}
	path := itemPrefix + p.UID
	for _, d := range []*App{a, b} {
		putPeerItem(t, d, profiles.Profile{UID: "main", Name: "main", Type: profiles.TypeLocal}, "main")
		putPeerItem(t, d, p, "accepted")
		if err := d.profiles.SetCurrent("main"); err != nil {
			t.Fatal(err)
		}
	}
	syncPeer(t, a)
	syncPeer(t, b)
	putPeerItem(t, b, p, "server")
	syncPeer(t, b)
	name := "my local edit"
	if _, err := a.profiles.Patch(p.UID, profiles.Patch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	r := syncPeer(t, a)
	if len(r.Conflicts) != 1 {
		t.Fatal(r)
	}
	c := r.Conflicts[0]
	if _, err := a.profiles.Update(t.Context(), p.UID, nil); err != nil {
		t.Fatal(err)
	}
	a.syncer = newSyncer(a)
	before := dav.objectGets.Load()
	r = syncPeer(t, a)
	if len(r.Conflicts) != 1 || !bytes.Equal(canonical(c), canonical(r.Conflicts[0])) || dav.objectGets.Load() != before {
		t.Errorf("quarantine invalidated existing conflict or redownloaded body: %v -> %v; gets %d -> %d", c, r.Conflicts, before, dav.objectGets.Load())
	}
	if err := (Sync{a}).Resolve(t.Context(), path, cloudsync.KeepRemote); err != nil {
		t.Fatal(err)
	}
	data, err := a.profiles.Content(p.UID)
	if err != nil || !bytes.Equal(data, syncSubscription("server")) || len(a.syncer.state.Conflicts) != 0 {
		t.Fatal("single resolution did not apply", err)
	}
}
