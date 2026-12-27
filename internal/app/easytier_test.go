package app

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestMeshTransportScope(t *testing.T) {
	e := config.EasyTier{Mode: "embedded", Active: "test", Profiles: []config.EasyTierProfile{{ID: "test", ProxyName: "Lab", Routes: []string{"10.24.0.0/24"}}}}
	st := coreapi.EasyTierStatus{Source: "embedded", Routes: []string{"0.0.0.0/0", "192.168.1.0/24"}, Peers: []coreapi.EasyTierPeer{{IPv4: "10.25.0.1"}, {IPv4: "127.0.0.1"}}}
	if got := meshInput(e, st); !slices.Equal(got.Routes, []string{"10.24.0.0/24", "10.25.0.1/32"}) {
		t.Fatalf("untrusted route imported: %q", got.Routes)
	}
	e.Mode = "system"
	if meshInput(e, st) != nil {
		t.Fatal("applied stale embedded routes to system client")
	}
	cfg := config.Defaults()
	cfg.EasyTier = e
	cfg.ProxySequences = []coreapi.Sequence{{ProfileUID: "A", Group: "priority"}}
	uploaded := syncable(cfg)
	for _, key := range []string{"easyTier", "proxySequences"} {
		if _, ok := uploaded[key]; ok {
			t.Fatalf("device state synced: %s", key)
		}
	}
	if etSecret("same", true) == etSecret("same", false) {
		t.Fatal("credential type collision")
	}
	b, _ := json.Marshal(e)
	for _, secret := range []string{"networkSecret", "configServer", "token"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("credential in settings: %s", secret)
		}
	}
}
