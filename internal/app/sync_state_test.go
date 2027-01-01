package app

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

func syncTestSetup(a *App) SyncSetup {
	a.ready = make(chan struct{})
	close(a.ready)
	return SyncSetup{URL: a.settings.Get().Sync.URL, AllowInsecure: true, Plain: true, Password: "new password"}
}

func TestSyncRetainsLocalOnFailedReplacement(t *testing.T) {
	a, _ := newSyncTestApp(t)
	p := profiles.Profile{UID: "local", Type: profiles.TypeRemote, URL: "https://test.invalid/1", Updated: 1}
	if err := a.profiles.UpsertItem(&p, p.UID, []byte("original")); err != nil {
		t.Fatal(err)
	}
	p.UID = "bad.uid"
	p.Updated = 10
	bad := canonical(itemFile{Meta: p, Content: syncSubscription("new")})
	for _, batch := range []map[string][]byte{{itemPrefix + p.UID: bad}, {itemPrefix + "local": nil, itemPrefix + "bad": []byte(`{`)}, {itemPrefix + "local": nil, pathOrder: []byte(`null`)}} {
		if err := (appSource{a: a}).Apply(t.Context(), batch); err == nil {
			t.Fatal("accepted broken replacement")
		}
		if data, err := a.profiles.Content("local"); err != nil || string(data) != "original" {
			t.Fatal("lost local subscription", err)
		}
	}
	if err := a.restoreSnapshot(t.Context(), cloudsync.Snapshot{Files: map[string][]byte{pathOrder: canonical([]string{"missing"})}}); err == nil {
		t.Fatal("accepted incomplete backup")
	}
	if _, err := a.profiles.Content("local"); err != nil {
		t.Fatal(err)
	}
	p.UID = "winner"
	content := syncSubscription("new")
	if err := (appSource{a: a}).Apply(t.Context(), map[string][]byte{itemPrefix + p.UID: canonical(itemFile{Meta: p, Content: content})}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.profiles.Content("local"); err == nil {
		t.Fatal("successful replacement left duplicate")
	}
	if data, err := a.profiles.Content("winner"); err != nil || !bytes.Equal(data, content) {
		t.Fatal(err)
	}
}

func TestSyncStateUnreadable(t *testing.T) {
	for _, kind := range []string{"unsealed", "wrong-key", "syntax", "partial", "null", "missing-id", "directory"} {
		t.Run(kind, func(t *testing.T) {
			a, dav := newSyncTestApp(t)
			setup := syncTestSetup(a)
			path := a.syncer.statePath()
			data := map[string]string{"syntax": `{`, "partial": `{"deviceId":"partial","base":1}`, "null": `null`, "missing-id": `{}`}
			var err error
			switch kind {
			case "unsealed":
				err = os.WriteFile(path, []byte(`{"deviceId":"old"}`), 0o600)
			case "wrong-key":
				err = a.sealer.WriteFile(path, []byte(`{"deviceId":"old"}`), "different-label")
			case "directory":
				if err = os.Remove(path); err == nil {
					err = os.Mkdir(path, 0o700)
				}
			default:
				err = a.sealer.WriteFile(path, []byte(data[kind]), syncStateLabel)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil && kind != "directory" {
				t.Fatal(err)
			}
			key, requests := a.secrets.Get(secretSyncKey), dav.requests.Load()
			a.syncer = newSyncer(a)
			sy, api, ctx := a.syncer, Sync{a}, t.Context()
			sy.start()
			defer sy.stop()
			sy.changed()
			if st := sy.statusSnapshot(); st.Enabled || st.Pending || st.LastError == "" || st.DeviceID != "" || sy.configured() || sy.trigger != nil {
				t.Fatalf("not isolated: %+v", st)
			}
			if _, err := api.Now(ctx); err == nil || api.Probe(ctx, setup).Error == "" {
				t.Fatal("manual operation allowed")
			}
			if _, err := api.Setup(ctx, setup); err == nil || api.Disable(ctx, true) == nil || api.Resolve(ctx, "x", cloudsync.KeepLocal) == nil {
				t.Fatal("state mutation allowed")
			}
			if _, err := api.CreateBackup(ctx, true); err == nil || api.RenameDevice(ctx, "x", "y") == nil {
				t.Fatal("remote operation allowed")
			}
			if _, err := api.CreateBackup(ctx, false); err != nil {
				t.Fatalf("local backup unavailable: %v", err)
			}
			if key != a.secrets.Get(secretSyncKey) || !a.settings.Get().Sync.Enabled || requests != dav.requests.Load() {
				t.Fatal("changed account or contacted DAV")
			}
			if kind == "directory" {
				if info, err := os.Stat(path); err != nil || !info.IsDir() {
					t.Fatal("replaced unreadable path")
				}
			} else if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
				t.Fatal("replaced existing state")
			}
		})
	}
}

func TestSyncStateWriteFailure(t *testing.T) {
	for _, op := range []string{"sync", "resolve", "setup", "forget", "management"} {
		t.Run(op, func(t *testing.T) {
			a, dav := newSyncTestApp(t)
			setup := syncTestSetup(a)
			sy, api, ctx := a.syncer, Sync{a}, t.Context()
			old, key, requests := sy.state, a.secrets.Get(secretSyncKey), dav.requests.Load()
			a.dirs.Sync = t.TempDir()
			if err := os.Mkdir(sy.statePath(), 0o700); err != nil {
				t.Fatal(err)
			}
			var err error
			switch op {
			case "sync":
				_, err = api.Now(ctx)
			case "resolve":
				err = api.Resolve(ctx, "x", cloudsync.KeepLocal)
				if dav.requests.Load() != requests || old.Resolutions != nil {
					t.Fatal("used uncommitted resolution")
				}
			case "setup":
				_, err = api.Setup(ctx, setup)
			case "forget":
				err = api.Disable(ctx, true)
			case "management":
				err = sy.withEngine(func(eng *cloudsync.Engine) error { eng.State.DeviceID = "new"; return nil })
			}
			if err == nil || sy.statusSnapshot().LastError == "" || sy.configured() || sy.state != old {
				t.Fatalf("failed write not isolated: %v", err)
			}
			if key != a.secrets.Get(secretSyncKey) || a.secrets.Has(secretSyncPassword) || !a.settings.Get().Sync.Enabled {
				t.Fatal("credentials or settings changed")
			}
		})
	}
}

func TestSyncAccountCannotChangeDuringOperation(t *testing.T) {
	a, dav := newSyncTestApp(t)
	setup := syncTestSetup(a)
	api, ctx := Sync{a}, t.Context()
	requests := dav.requests.Load()
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- a.syncer.withEngine(func(*cloudsync.Engine) error {
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("operation did not start: %v", err)
	}
	_, setupErr := api.Setup(ctx, setup)
	disableErr := api.Disable(ctx, true)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if setupErr == nil || disableErr == nil || dav.requests.Load() != requests {
		t.Fatal("account change crossed an active operation")
	}
	if _, err := api.Setup(ctx, setup); err != nil {
		t.Fatal(err)
	}
	defer a.syncer.stop()
	if err := api.Disable(ctx, true); err != nil || a.syncer.configured() {
		t.Fatalf("forget after setup: %v", err)
	}
}

func TestSyncAccountSettingsRollback(t *testing.T) {
	a, _ := newSyncTestApp(t)
	path := filepath.Join(t.TempDir(), "settings.json")
	store, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	a.settings = store
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := a.syncer.commitLocked(&cloudsync.State{DeviceID: "original", KeyID: "old-vault"}); err != nil {
		t.Fatal(err)
	}
	key, old := a.secrets.Get(secretSyncKey), a.syncer.state
	if err := (Sync{a}).Disable(t.Context(), true); err == nil {
		t.Fatal("ignored settings error")
	}
	if a.secrets.Get(secretSyncKey) != key || a.syncer.state != old || a.syncer.checkState() != nil || newSyncer(a).state.KeyID != old.KeyID {
		t.Fatal("did not restore previous account")
	}
}
