package cloudsync

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestUnchangedConflictDoesNotDownloadAgain(t *testing.T) {
	for _, etags := range []bool{true, false} {
		t.Run(fmt.Sprint("etags=", etags), func(t *testing.T) {
			s := newServer(t, etags)
			a := newDevice(t, s, "a", "test-passphrase", "ask")
			b := newDevice(t, s, "b", "test-passphrase", "ask")
			const path = "profile/x"
			b.eng.Mergeable = func(p string) bool { return p == path }
			b.src.merge = mergeRefreshes
			set := func(d *device, body string) { d.src.set(path, `{"content":"`+body+`"}`) }
			set(a, "original")
			a.sync(t)
			b.sync(t)
			set(a, "server")
			a.sync(t)
			set(b, "client")
			check := func(requests int64) {
				t.Helper()
				before, _, down := b.eng.Client.Traffic()
				r := b.sync(t)
				after, _, total := b.eng.Client.Traffic()
				t.Logf("conflict check: %d requests, %d response bytes", after-before, total-down)
				if after-before != requests || len(r.Conflicts) != 1 || len(r.Pushed)+len(r.Merged)+len(r.Pulled) != 0 {
					t.Fatalf("requests=%d want %d report=%+v", after-before, requests, r)
				}
			}
			check(2) // manifest + remote object
			check(1)
			// The decision survives a restart even though the manifest cache does not.
			data, err := json.Marshal(b.eng.State)
			if err != nil {
				t.Fatal(err)
			}
			b.eng.Cache = ManifestCache{}
			b.eng.State = &State{}
			if err := json.Unmarshal(data, b.eng.State); err != nil {
				t.Fatal(err)
			}
			check(1)
			set(b, "edited client")
			check(2)
			set(a, "edited server")
			a.sync(t)
			check(2)
			check(1)
			if err := b.eng.State.Resolve(path, KeepRemote); err != nil {
				t.Fatal(err)
			}
			if r := b.sync(t); len(r.Pulled) != 1 || len(r.Conflicts) != 0 || b.src.get(path) != a.src.get(path) {
				t.Fatalf("resolution skipped: %+v", r)
			}
		})
	}
}

func TestConditionalManifestStillChecksLocalEdits(t *testing.T) {
	s := newServer(t, true)
	a := newDevice(t, s, "a", "test-passphrase", "ask")
	a.src.set("file", strings.Repeat("a", 1000))
	a.sync(t)
	before, up, down := a.eng.Client.Traffic()
	a.sync(t)
	after, uploaded, downloaded := a.eng.Client.Traffic()
	if after-before != 1 || uploaded != up || downloaded != down {
		t.Fatalf("idle sync requests=%d up=%d down=%d", after-before, uploaded-up, downloaded-down)
	}
	a.src.set("file", "edit after idle")
	if r := a.sync(t); len(r.Pushed) != 1 {
		t.Fatalf("304 hid local edits: %+v", r)
	}
	b := newDevice(t, s, "b", "test-passphrase", "ask")
	b.sync(t)
	if b.src.get("file") != "edit after idle" {
		t.Fatal("remote edit missing")
	}
}
