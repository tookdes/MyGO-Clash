package easynet

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestSystemObserverOnlyBridgesSameLiveNode(t *testing.T) {
	now := time.Now()
	live := coreapi.EasyTierStatus{Source: "system", BackendState: "Running", Interface: "et0", IPv4: "10.5.0.2", NativePrefix: "10.5.0.0/24", Hostname: "me"}
	full := live
	full.Peers = []coreapi.EasyTierPeer{{IPv4: "10.5.0.3", Hostname: "nas"}}
	full.Routes = []string{"10.6.0.0/24"}
	var o SystemObserver
	o.remember(full, 42, 3, false, now)
	outage := live
	outage.Error = "both queries failed"
	for _, age := range []time.Duration{5, 15, 21} {
		got := o.remember(outage, 42, 3, true, now.Add(age*time.Second))
		if (len(got.Peers) == 1 && len(got.Routes) == 1) != (age < 20) || got.Error == "" {
			t.Fatalf("at %ds: %+v", age, got)
		}
	}
	for _, change := range []string{"node", "unknown", "index", "interface", "ip", "prefix", "empty", "partial"} {
		o.remember(full, 42, 3, false, now)
		id, idx, sample, failed := uint32(42), 3, outage, true
		switch change {
		case "node":
			id++
		case "unknown":
			id = 0
		case "index":
			idx++
		case "interface":
			sample.Interface = "et1"
		case "ip":
			sample.IPv4 = "10.5.0.6"
		case "prefix":
			sample.NativePrefix = "10.5.0.0/25"
		case "empty":
			sample, failed = live, false
		case "partial":
			failed = false
		}
		if got := o.remember(sample, id, idx, failed, now.Add(time.Second)); len(got.Peers)+len(got.Routes) != 0 {
			t.Fatalf("%s borrowed old table: %+v", change, got)
		}
		if got := o.remember(outage, 42, 3, true, now.Add(2*time.Second)); len(got.Peers) != 0 {
			t.Fatalf("%s resurrected old table", change)
		}
	}
}

func TestSystemObserverRejectsUnverifiedCLI(t *testing.T) {
	asset, ok := easyTierAssets()
	if !ok {
		t.Skip("no pinned release")
	}
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{asset.cli, asset.archiveName()} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("untrusted"), 0700); err != nil {
			t.Fatal(err)
		}
		if path := new(SystemObserver).installedCLI(home); path != "" {
			t.Fatalf("accepted %s", path)
		}
	}
}
