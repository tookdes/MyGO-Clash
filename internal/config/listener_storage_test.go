package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

func TestListenerValidationAndMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	key, _ := secure.NewSealer(secure.RandomBytes(32), nil)
	if Defaults().Agent.Enabled {
		t.Fatal("agent enabled by default")
	}
	for _, bad := range []string{`"controller":{"enabled":true,"address":":9090"}`, `"controller":{"enabled":true,"address":"[::]:9090","secret":" "}`, `"controller":{"enabled":true,"address":"localhost:7897"}`, `"controller":{"enabled":true,"address":"localhost:65536"}`, `"controller":{"enabled":true,"address":"localhost:0"}`, `"allowLan":true,"lanAuth":{"enabled":true,"username":"alice"}`} {
		raw := `{"clash":{` + bad + `}}`
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadWithSealer(path, key); err == nil {
			t.Fatal("accepted", raw)
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != raw {
			t.Fatal("rewrote invalid file")
		}
	}
	legacy := `{"agent":{"enabled":true},"clash":{"allowLan":true,"lanAuth":{"enabled":true,"username":"marker-user","password":"marker-password"},"controller":{"enabled":true,"address":":9090","secret":"marker-secret"}}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		store, err := LoadWithSealer(path, key)
		if err != nil {
			t.Fatal(err)
		}
		st := store.Get()
		if st.Agent != (Agent{}) || !st.Clash.AllowLAN || !st.Clash.LANAuth.Enabled || !st.Clash.Controller.Enabled || st.Clash.credentials() != (listenerCredentials{"marker-user", "marker-password", "marker-secret"}) {
			t.Fatal("lost settings")
		}
		before, err := os.ReadFile(path)
		if err != nil || bytes.Contains(before, []byte("marker")) {
			t.Fatal("plaintext on disk")
		}
		legacyView := Defaults()
		if err := json.Unmarshal(before, &legacyView); err != nil || legacyView.Clash.AllowLAN || legacyView.Clash.Controller.Enabled {
			t.Fatal("downgrade would expose an unauthenticated listener", err)
		}
		wrong, _ := secure.NewSealer(secure.RandomBytes(32), nil)
		if _, err := LoadWithSealer(path, wrong); err == nil {
			t.Fatal("wrong key accepted")
		}
		if b, err := os.ReadFile(path); err != nil || !bytes.Equal(before, b) {
			t.Fatal("damaged sealed credentials")
		}
		if _, _, err := store.Patch([]byte(`{"theme":"dark"}`)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAgentRequiresLocalConsent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	legacy := `{"agent":{"enabled":true,"allowChanges":true}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	reopen := func(want Agent) *Store {
		t.Helper()
		s, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Get().Agent; got != want {
			t.Fatalf("agent = %+v, want %+v", got, want)
		}
		return s
	}
	store := reopen(Agent{})
	if b, err := os.ReadFile(path); err != nil || string(b) != legacy {
		t.Fatal("rewrote settings solely for consent", err)
	}
	for _, tc := range []struct {
		patch string
		want  Agent
	}{
		{`{"agent":{"allowChanges":true}}`, Agent{}},
		{`{"agent":{"enabled":true}}`, Agent{Enabled: true}},
		{`{"agent":{"allowChanges":true}}`, Agent{Enabled: true, AllowChanges: true}},
		{`{"agent":{"enabled":false}}`, Agent{}},
		{`{"agent":{"enabled":true}}`, Agent{Enabled: true}},
	} {
		if _, st, err := store.Patch([]byte(tc.patch)); err != nil || st.Agent != tc.want {
			t.Fatal(tc.patch, st.Agent, err)
		}
		var disk diskSettings
		b, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(b, &disk) != nil || !disk.AgentConsent || disk.Agent != tc.want {
			t.Fatal("invalid agent consent on disk", err)
		}
		store = reopen(tc.want)
	}
}
