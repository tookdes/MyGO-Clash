package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

func TestEasyTierSealedMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	key := func() *secure.Sealer {
		s, err := secure.NewSealer(secure.RandomBytes(32), nil)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sealer := key()
	legacy := Defaults()
	legacy.EasyTier = EasyTier{Mode: "external", Active: "a", Profiles: []EasyTierProfile{
		{ID: "a", ConfigTOML: "[network_identity]\nnetwork_secret = 'active-marker'\n", RPCPortal: "19888"},
		{ID: "b", ConfigTOML: "config_server = 'wss://example.invalid/inactive-marker'\n"},
	}}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	read := func() []byte {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if _, err := Load(path); err == nil || !bytes.Equal(read(), raw) {
		t.Fatal("migration without a key should fail without changing the file")
	}
	store, err := LoadWithSealer(path, sealer)
	if err != nil {
		t.Fatal(err)
	}
	sealed := read()
	if bytes.Contains(sealed, []byte("marker")) || bytes.Contains(sealed, []byte("configToml")) {
		t.Fatal("plaintext left on disk by migration")
	}
	if _, err := LoadWithSealer(path, key()); err == nil || !bytes.Equal(read(), sealed) {
		t.Fatal("opening with another key damaged the file")
	}
	if _, _, err := store.Patch([]byte(`{"theme":"dark"}`)); err != nil {
		t.Fatal(err)
	}
	store, err = LoadWithSealer(path, sealer)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range store.Get().EasyTier.Profiles {
		if p.ConfigTOML != legacy.EasyTier.Profiles[i].ConfigTOML {
			t.Fatalf("profile %d did not survive a settings change and reload", i)
		}
	}
	_, _, err = store.Update(func(st *Settings) {
		st.EasyTier.Profiles = st.EasyTier.Profiles[:1]
		st.EasyTier.Profiles[0].ConfigTOML = "hostname = 'new-marker'\n"
	})
	if err != nil {
		t.Fatal(err)
	}
	var disk diskSettings
	if err := json.Unmarshal(read(), &disk); err != nil || len(disk.EasyTierConfigs) != 1 || disk.EasyTierConfigs["a"] == nil || bytes.Contains(read(), []byte("marker")) {
		t.Fatal("profile update left plaintext or orphaned ciphertext")
	}
	if store.Get().EasyTier.ActiveProfile().ConfigTOML == "" {
		t.Fatal("saving mutated the in-memory configuration")
	}
}
