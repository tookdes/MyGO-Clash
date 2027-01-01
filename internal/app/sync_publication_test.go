package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/secure"
)

func TestSyncQuarantinesRefreshAcrossRestart(t *testing.T) {
	a, _ := newSyncTestApp(t)
	var port atomic.Int32
	port.Store(1080)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "proxies: [{name: node, type: socks5, server: 192.0.2.1, port: %d}]\nrules: ['MATCH,node']\n", port.Load())
	}))
	defer srv.Close()
	dir := t.TempDir()
	open := func() {
		t.Helper()
		m, err := profiles.Open(dir, a.sealer)
		if err != nil {
			t.Fatal(err)
		}
		a.profiles = m
		m.OnSyncChange = func() { a.syncer.categoryChanged("profiles") }
	}
	open()
	ctx := t.Context()
	p, err := a.profiles.Create(ctx, profiles.NewProfile{Type: profiles.TypeRemote, URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	path := itemPrefix + p.UID
	check := func(expected string) {
		t.Helper()
		if _, err := a.syncer.run(ctx); err != nil {
			t.Fatal(err)
		}
		entry, present := a.syncer.lastManifest.Entries[path]
		data := a.syncer.state.BaseData[path]
		if expected == "" {
			if present || data != nil {
				t.Fatal("initial candidate published")
			}
			return
		}
		var item itemFile
		if !present || entry.Deleted || json.Unmarshal(data, &item) != nil || !bytes.Contains(item.Content, []byte("port: "+expected)) {
			t.Fatalf("wanted %s; present=%t deleted=%t base=%s", expected, present, entry.Deleted, data)
		}
	}
	current := func() *profiles.Runtime {
		t.Helper()
		rt, err := a.profiles.Generate(ctx, profiles.Inputs{})
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}
	confirm := func(rt *profiles.Runtime) {
		t.Helper()
		if err := a.profiles.ConfirmApplied(rt); err != nil {
			t.Fatal(err)
		}
	}
	check("")
	first := current()
	confirm(first)
	check("1080")
	port.Store(1081)
	if _, err := a.profiles.Update(ctx, p.UID, nil); err != nil {
		t.Fatal(err)
	}
	confirm(first)
	check("1080")
	open()
	check("1080")
	confirm(current())
	if !a.syncer.statusSnapshot().Pending {
		t.Fatal("missing sync after late confirmation")
	}
	check("1081")
}

func TestSyncTargetCrashWindows(t *testing.T) {
	for _, phase := range []string{"state", "credentials", "settings"} {
		t.Run(phase, func(t *testing.T) {
			a, dav := newSyncTestApp(t)
			old := a.settings.Get().Sync
			next := old
			next.Username = "new-user"
			target := syncTarget(next)
			x := cloneState(a.syncer.state)
			x.AccountTarget = target
			if err := a.syncer.commitLocked(x); err != nil {
				t.Fatal(err)
			}
			if phase != "state" {
				if err := a.secrets.SetBatch(map[string]string{secretSyncTarget: target, secretSyncKey: a.secrets.Get(secretSyncKey), secretSyncPassword: "new-password"}); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "settings" {
				if _, _, err := a.settings.Update(func(st *config.Settings) { st.Sync = next }); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			a.secrets, err = secure.OpenSecrets(filepath.Join(a.dirs.Data, "secrets.bin"), a.sealer)
			if err != nil {
				t.Fatal(err)
			}
			a.syncer = newSyncer(a)
			before := dav.requests.Load()
			_, err = a.syncer.run(t.Context())
			if phase != "settings" {
				if err == nil || before != dav.requests.Load() || a.syncer.configured() || a.syncer.statusSnapshot().LastError == "" {
					t.Fatalf("used incomplete account: %v", err)
				}
			} else if err != nil || !a.syncer.configured() || before == dav.requests.Load() {
				t.Fatal("complete account unavailable", err)
			}
		})
	}
}

func TestNudgesUseOnlyCurrentPeersAndNeverRedirect(t *testing.T) {
	st := coreapi.TailscaleStatus{BackendState: "Running", Peers: []coreapi.TailscalePeer{{TailscaleIPs: []string{"100.99.88.77", "127.0.0.1", "169.254.1.1", "name.invalid"}}}}
	if peers := nudgePeers(st); len(peers) != 1 || !peers["100.99.88.77:47393"] {
		t.Fatal(peers)
	}
	st.BackendState = "Stopped"
	if len(nudgePeers(st)) > 0 {
		t.Fatal("used stale peers")
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	if err := postDirect(t.Context(), srv.Listener.Addr().String(), []byte("test")); err != nil || hits.Load() != 1 {
		t.Fatalf("followed redirect: %v", err)
	}
}
