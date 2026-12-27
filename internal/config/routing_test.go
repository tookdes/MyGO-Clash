package config

import (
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
		s.ProxySequences = []coreapi.Sequence{{ProfileUID: "P1", Group: "G", Order: []string{"c", "a"}, Enabled: true}, {ProfileUID: "P2", Group: "G", Order: []string{}, Enabled: true}}
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rules := store.Get().ProxySequences
	if len(rules) != 2 || !slices.Equal(rules[0].Order, []string{"c", "a"}) || len(rules[1].Order) != 0 || !rules[1].Enabled || rules[0].MaxFailures != 2 || rules[0].IntervalSec != 30 || rules[0].RecoverHits != 2 {
		t.Fatalf("changed priority order on disk: %#v", rules)
	}
	_, _, err = store.Update(func(s *Settings) { s.ProxySequences[0].TestURL = "file:///path" })
	if err == nil || store.Get().ProxySequences[0].TestURL != "" {
		t.Fatal("saved an invalid probe URL")
	}
}

func TestMeshPrivateAddressGuard(t *testing.T) {
	s := Defaults()
	if s.EasyTier.Mode != "off" {
		t.Fatal("EasyTier must be opt-in")
	}
	// The embedded WASM node is gone: an old embedded mode is turned off.
	s.EasyTier.Mode = "embedded"
	s.EasyTier.Active = "test"
	s.EasyTier.Profiles = []EasyTierProfile{{ID: "test", NetworkName: "demo", NativeTUN: true}}
	if err := s.Normalize(); err != nil {
		t.Fatal(err)
	}
	if s.EasyTier.Mode != "off" {
		t.Fatalf("embedded mode was not turned off: %q", s.EasyTier.Mode)
	}
}
