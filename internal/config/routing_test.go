package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestPriorityPersistenceAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	store, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = store.Update(func(s *Settings) {
		// A disabled draft may be empty, but enabling it would lock the selector.
		s.ProxySequences = []coreapi.Sequence{{ProfileUID: "P1", Group: "G", Order: []string{"c", "a"}, Enabled: true}, {ProfileUID: "P2", Group: "G", Order: []string{}}}
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rules := store.Get().ProxySequences
	if len(rules) != 2 || !slices.Equal(rules[0].Order, []string{"c", "a"}) || len(rules[1].Order) != 0 || rules[1].Enabled || rules[0].MaxFailures != 2 || rules[0].IntervalSec != 30 || rules[0].RecoverHits != 2 {
		t.Fatalf("changed priority order on disk: %#v", rules)
	}
	if _, _, err := store.Update(func(s *Settings) { s.ProxySequences[1].Enabled = true }); err == nil {
		t.Fatal("accepted enabled empty priority group")
	}
	_, _, err = store.Update(func(s *Settings) { s.ProxySequences[0].TestURL = "file:///path" })
	if err == nil || store.Get().ProxySequences[0].TestURL != "" {
		t.Fatal("saved an invalid probe URL")
	}
}

func TestPriorityLegacyEmptyRemainsBlocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(`{"proxySequences":[{"profileUid":"p","group":"g","enabled":true,"order":[]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	_, cur, err := store.Update(func(s *Settings) { s.SilentStart = true })
	if err != nil || !cur.ProxySequences[0].Enabled || len(cur.ProxySequences[0].Order) != 0 {
		t.Fatal("load changed the legacy allowlist or blocked unrelated settings", err)
	}
}

func TestMeshPrivateAddressGuard(t *testing.T) {
	s := Defaults()
	if s.EasyTier.Mode != "off" {
		t.Fatal("EasyTier must be opt-in")
	}
	// The embedded WASM node is gone: an old embedded mode is turned off.
	if err := json.Unmarshal([]byte(`{"mode":"embedded","active":"test","profiles":[{"id":"test","networkName":"demo","nativeTun":true,"proxyName":"DIRECT"}]}`), &s.EasyTier); err != nil {
		t.Fatal(err)
	}
	if err := s.Normalize(); err != nil {
		t.Fatal(err)
	}
	if s.EasyTier.Mode != "off" {
		t.Fatalf("embedded mode was not turned off: %q", s.EasyTier.Mode)
	}
}
