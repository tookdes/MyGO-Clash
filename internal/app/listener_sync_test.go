package app

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/secure"
)

func TestListenerSyncBoundary(t *testing.T) {
	st := config.Defaults()
	st.Clash.LANAuth = config.LANAuth{Enabled: true, Username: "alice", Password: "private"}
	st.Clash.Controller.Secret = "private"
	out := canonical(syncable(st))
	for _, key := range []string{"private", "lanAuth", "controller"} {
		if bytes.Contains(out, []byte(key)) {
			t.Fatal("synced", key)
		}
	}
	in := map[string]any{"CLASH": map[string]any{"LANAuth": nil, "CONTROLLER": map[string]any{"secret": "remote"}, "mode": "rule"}}
	stripDeviceSettings(in)
	if c, ok := in["CLASH"].(map[string]any); !ok || len(c) != 1 || c["mode"] != "rule" {
		t.Fatal(in)
	}
}

func TestWebDAVPasswordBoundary(t *testing.T) {
	a := newDashTestApp(t)
	key, _ := secure.NewSealer(secure.RandomBytes(32), nil)
	var err error
	a.secrets, err = secure.OpenSecrets(filepath.Join(t.TempDir(), "secrets"), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.secrets.Set(secretSyncPassword, "saved"); err != nil {
		t.Fatal(err)
	}
	_, cur, err := a.settings.Update(func(st *config.Settings) { st.Sync.URL = "https://example.invalid"; st.Sync.Username = "alice" })
	if err != nil {
		t.Fatal(err)
	}
	same := SyncSetup{URL: cur.Sync.URL, Username: cur.Sync.Username}
	if _, _, pw, err := (Sync{a}).setupClient(same); err != nil || pw != "saved" {
		t.Fatal("same target", err)
	}
	for _, changed := range []SyncSetup{{URL: "https://other.invalid", Username: "alice"}, {URL: same.URL, Username: "bob"}, {URL: same.URL, Username: "alice", Dir: "other"}} {
		if _, _, pw, _ := (Sync{a}).setupClient(changed); pw != "" {
			t.Fatal("reused password")
		}
	}
	if _, _, err := a.settings.Patch([]byte(`{"sync":{"url":"https://other.invalid"}}`)); err == nil {
		t.Fatal("patch redirected credentials")
	}
}
