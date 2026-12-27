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
	s.EasyTier.Mode = "embedded"
	s.EasyTier.Active = "test"
	s.EasyTier.Profiles = []EasyTierProfile{{ID: "test", NetworkName: "demo", NativeTUN: true}}
	for _, ip := range []string{"", "10.0.0.1", "192.168.2.1/0", "1.1.1.2/24", "192.168.1.0/24"} {
		s.EasyTier.Profiles[0].IPv4 = ip
		if s.Normalize() == nil {
			t.Fatal(ip)
		}
	}
	s.EasyTier.Profiles[0].IPv4 = "10.22.5.4/24"
	if err := s.Normalize(); err != nil {
		t.Fatal(err)
	}
	s.EasyTier.Profiles[0].Peers = []string{"tcp://user:credential@example.invalid:11010"}
	if s.Normalize() == nil {
		t.Fatal("peer URL contains credentials")
	}
}
