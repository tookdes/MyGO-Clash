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
	e := config.EasyTier{Mode: "external", Active: "test", Profiles: []config.EasyTierProfile{{ID: "test", ConfigTOML: "hostname = \"x\"\n"}}}
	st := coreapi.EasyTierStatus{Source: "external", BackendState: "Running", Routes: []string{"0.0.0.0/0", "192.168.1.0/24"}, Peers: []coreapi.EasyTierPeer{{IPv4: "10.25.0.1"}, {IPv4: "127.0.0.1"}}}
	// The external core reports only its own routes; peers and bogus routes
	// are not imported into the routing table.
	if got := meshInput(e, st); got == nil || !slices.Equal(got.Routes, []string{"10.25.0.1/32", "192.168.1.0/24"}) {
		t.Fatalf("unexpected routes: %+v", got)
	}
	st.Source = "system"
	if meshInput(e, st) != nil {
		t.Fatal("applied stale external routes to system client")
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
	b, _ := json.Marshal(e)
	for _, secret := range []string{"networkSecret", "configServer", "token"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("credential in settings: %s", secret)
		}
	}
}
