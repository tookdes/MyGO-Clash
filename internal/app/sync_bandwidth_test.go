package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xwebdav "golang.org/x/net/webdav"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

type testDAV struct {
	objectGets      atomic.Int64
	conditionalGets atomic.Int64
	requests        atomic.Int64
	puts            atomic.Int64
	limit           atomic.Int32
}

func newSyncTestApp(t *testing.T) (*App, *testDAV) {
	t.Helper()
	dav := &testDAV{}
	fs := &xwebdav.Handler{FileSystem: xwebdav.NewMemFS(), LockSystem: xwebdav.NewMemLS()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dav.requests.Add(1)
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/objects/") {
			dav.objectGets.Add(1)
		}
		if r.Method == http.MethodGet && r.Header.Get("If-None-Match") != "" {
			dav.conditionalGets.Add(1)
		}
		if code := dav.limit.Load(); code != 0 {
			w.WriteHeader(int(code))
			return
		}
		if r.Method == http.MethodPut {
			dav.puts.Add(1)
		}
		fs.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	a := newDashTestApp(t)
	a.dirs.Sync, a.dirs.Backups = t.TempDir(), t.TempDir()
	var err error
	a.sealer, err = secure.NewSealer(secure.RandomBytes(32), nil)
	if err != nil {
		t.Fatal(err)
	}
	a.secrets, err = secure.OpenSecrets(filepath.Join(a.dirs.Data, "secrets.bin"), a.sealer)
	if err != nil {
		t.Fatal(err)
	}
	a.profiles, err = profiles.Open(t.TempDir(), a.sealer)
	if err != nil {
		t.Fatal(err)
	}
	a.syncer = newSyncer(a)
	a.profiles.OnSyncChange = func() { a.syncer.categoryChanged("profiles") }
	_, st, err := a.settings.Update(func(st *config.Settings) {
		st.Sync.URL = srv.URL
		st.Sync.AllowInsecure = true
		st.Sync.Enabled = true
		st.Sync.Categories = []string{"profiles"}
		st.Notifications = false
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := a.syncer.client(st.Sync, "")
	if err != nil {
		t.Fatal(err)
	}
	keys, _, err := cloudsync.OpenVault(t.Context(), c, st.Sync.Dir, "", true, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.syncer.keepKeys(keys); err != nil {
		t.Fatal(err)
	}
	return a, dav
}

func TestManualSyncDoesNotRunInBackground(t *testing.T) {
	a, dav := newSyncTestApp(t)
	sy := a.syncer
	sy.start()
	defer sy.stop()
	before := dav.requests.Load()
	for _, enabled := range []bool{true, false} {
		_, _, err := a.settings.Update(func(st *config.Settings) {
			st.Sync.Enabled = enabled
			st.Sync.IntervalMinutes = 0
			st.Sync.Tailnet = true
			st.Sync.OnChange = true
		})
		if err != nil {
			t.Fatal(err)
		}
		sy.restart()
		sy.changed()
		sy.nudged()
		if sy.trigger != nil || sy.cancel != nil || !sy.status.Pending || newNudger(a).enabled() {
			t.Fatal("manual mode armed an automatic trigger")
		}
		for _, reason := range []string{"startup", "periodic", "change", "tailnet"} {
			if _, err := sy.runReason(t.Context(), reason); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := sy.overview(t.Context(), false, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	if dav.requests.Load() != before {
		t.Fatal("manual/disabled mode contacted WebDAV")
	}
	if _, err := sy.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if dav.requests.Load() == before || sy.status.Pending {
		t.Fatal("explicit sync was disabled")
	}
}

func TestSyncCooldownAcrossRestarts(t *testing.T) {
	a, dav := newSyncTestApp(t)
	dav.limit.Store(507)
	before := dav.requests.Load()
	_, err := a.syncer.runReason(t.Context(), "startup")
	var limited *webdav.LimitError
	if !errors.As(err, &limited) || dav.requests.Load() != before+1 {
		t.Fatalf("quota response: %v", err)
	}
	a.syncer = newSyncer(a)
	if time.Until(a.syncer.state.RetryAt) < 23*time.Hour {
		t.Fatal("cooldown lost across restart")
	}
	dav.limit.Store(0)
	for _, reason := range []string{"startup", "change", "periodic", "tailnet"} {
		if _, err := a.syncer.runReason(t.Context(), reason); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := a.syncer.overview(t.Context(), false, true, nil); err != nil {
		t.Fatal(err)
	}
	if dav.requests.Load() != before+1 {
		t.Fatal("cooldown did not suppress automatic requests")
	}
	if _, err := a.syncer.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !a.syncer.state.RetryAt.IsZero() {
		t.Fatal("successful manual sync should lift cooldown")
	}
	before = dav.requests.Load()
	for range 100 {
		if _, err := a.syncer.runReason(t.Context(), "tailnet"); err != nil {
			t.Fatal(err)
		}
	}
	if dav.requests.Load() != before {
		t.Fatal("automatic sync gap ignored")
	}
}

func TestBackupQuotaStopsAutomaticSync(t *testing.T) {
	a, dav := newSyncTestApp(t)
	dav.limit.Store(507)
	api := Sync{a}
	if _, err := api.CreateBackup(t.Context(), true); err == nil {
		t.Fatal("remote backup did not report quota error")
	}
	a.syncer = newSyncer(a)
	dav.limit.Store(0)
	before := dav.requests.Load()
	if _, err := a.syncer.runReason(t.Context(), "startup"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.syncer.overview(t.Context(), false, true, nil); err != nil {
		t.Fatal(err)
	}
	if dav.requests.Load() != before {
		t.Fatal("automatic request after backup quota error")
	}
	name, err := api.CreateBackup(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	_, list, err := a.syncer.overview(t.Context(), true, false, nil)
	if err != nil || len(list) != 1 || list[0].Name != name || !list[0].Remote {
		t.Fatalf("explicit refresh: %+v, %v", list, err)
	}
	before = dav.requests.Load()
	if _, cached, err := a.syncer.overview(t.Context(), false, false, list); err != nil || len(cached) != 1 || dav.requests.Load() != before {
		t.Fatal("local reload did not reuse the backup list")
	}
	if err := api.DeleteBackup(t.Context(), name, true); err != nil {
		t.Fatal(err)
	}
	if _, list, err := a.syncer.overview(t.Context(), true, false, list); err != nil || len(list) != 0 {
		t.Fatalf("deleted backup still listed: %+v, %v", list, err)
	}
}

func TestSubscriptionRefreshDuringConflict(t *testing.T) {
	a, dav := newSyncTestApp(t)
	b, _ := newSyncTestApp(t)
	if _, _, err := b.settings.Update(func(st *config.Settings) { st.Sync.URL = a.settings.Get().Sync.URL }); err != nil {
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
	run := func(device *App, conflicts int) {
		t.Helper()
		r, err := device.syncer.run(t.Context())
		if err != nil || len(r.Conflicts) != conflicts {
			t.Fatalf("sync: %+v, %v", r, err)
		}
	}
	put(a, "base")
	put(b, "base")
	run(a, 0)
	run(b, 0)
	put(a, "server")
	run(a, 0)
	put(b, "local")
	run(b, 1)
	b.syncer = newSyncer(b)
	p.Updated++
	p.Usage = &profiles.Usage{Download: 5000}
	put(b, "local")
	before := dav.requests.Load()
	run(b, 1)
	if n := dav.requests.Load() - before; n != 1 {
		t.Fatalf("refresh during conflict: got %d requests, want just the manifest", n)
	}
	put(b, "edited")
	before = dav.requests.Load()
	run(b, 1)
	if n := dav.requests.Load() - before; n != 2 {
		t.Fatalf("body edit: got %d requests, want a fresh merge attempt", n)
	}
}

func TestRefreshOnlySyncDoesNotUpload(t *testing.T) {
	a, dav := newSyncTestApp(t)
	p := profiles.Profile{UID: "demo", Name: "demo", Type: profiles.TypeRemote, URL: "https://example.invalid/sub", Updated: 10, Usage: &profiles.Usage{Download: 1}}
	content := bytes.Repeat([]byte("sample\n"), 32768)
	put := func() {
		t.Helper()
		if err := a.profiles.UpsertItem(&p, p.UID, content); err != nil {
			t.Fatal(err)
		}
	}
	put()
	run := func() cloudsync.Report {
		t.Helper()
		r, err := a.syncer.run(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	path := itemPrefix + p.UID
	if !slices.Contains(run().Pushed, path) {
		t.Fatal("missing first upload")
	}
	p.Updated = 1000
	p.Usage = &profiles.Usage{Download: 5000}
	p.Suggested = 60
	put()
	before, puts := dav.requests.Load(), dav.puts.Load()
	if r := run(); len(r.Pushed) != 0 || dav.puts.Load() != puts || dav.requests.Load() != before+1 {
		t.Fatalf("metadata-only sync uploaded data: %+v", r)
	}
	snap, err := a.remoteSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	var file itemFile
	if err := json.Unmarshal(snap.Files[path], &file); err != nil || file.Meta.Updated != p.Updated || file.Meta.Usage.Download != 5000 {
		t.Fatalf("backup lost current metadata: %v", err)
	}
	name := "renamed"
	if _, err := a.profiles.Patch(p.UID, profiles.Patch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	if !a.syncer.status.Pending || !slices.Contains(run().Pushed, path) {
		t.Fatal("user edit was suppressed")
	}
	p.Name = name
	content[0] = 'X'
	put()
	if !slices.Contains(run().Pushed, path) {
		t.Fatal("new subscription content was suppressed")
	}
	if err := (appSource{a: a}).Apply(t.Context(), map[string][]byte{path: canonical(itemFile{Meta: p, Content: syncSubscription("xyz")}), pathOrder: canonical([]string{p.UID})}); err != nil {
		t.Fatal(err)
	}
	if a.syncer.status.Pending {
		t.Fatal("remote writeback triggered a local sync")
	}
}

func TestSyncChangesRespectCategories(t *testing.T) {
	old := config.Defaults()
	cur := old
	cur.Sync.Categories = []string{"settings"}
	cur.DNS.DefaultOverride = !old.DNS.DefaultOverride
	if syncSettingsChanged(old, cur) {
		t.Fatal("excluded DNS triggered sync")
	}
	cur.Sync.Categories = []string{"dns"}
	if !syncSettingsChanged(old, cur) {
		t.Fatal("DNS change missed")
	}
	cur = old
	cur.Sync.Categories = []string{"profiles"}
	cur.Theme = "other"
	if syncSettingsChanged(old, cur) {
		t.Fatal("excluded settings triggered sync")
	}
}
