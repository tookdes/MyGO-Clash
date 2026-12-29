package app

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/secure"
)

func TestLANListenerStaysOnDevice(t *testing.T) {
	a := newDashTestApp(t)
	a.core = &coremgr.Manager{}
	a.ts = &tailscaleManager{a: a}
	a.et = &easyTierManager{a: a}
	sealer, err := secure.NewSealer(secure.RandomBytes(32), nil)
	if err != nil {
		t.Fatal(err)
	}
	a.profiles, err = profiles.Open(t.TempDir(), sealer)
	if err != nil {
		t.Fatal(err)
	}
	src := appSource{a: a}
	snapshot := func() []byte {
		t.Helper()
		files, err := src.snapshot(map[string]bool{"settings": true})
		if err != nil {
			t.Fatal(err)
		}
		return files[pathSettings].Data
	}
	if a.settings.Get().Clash.AllowLAN {
		t.Fatal("new devices must not listen on the LAN")
	}
	off := snapshot()
	if bytes.Contains(off, []byte(`"allowLan"`)) {
		t.Error("local LAN switch in settings snapshot")
	}
	if err := src.Apply(t.Context(), map[string][]byte{pathSettings: []byte(`{"clash":{"allowLan":true,"mode":"global"}}`)}); err != nil {
		t.Fatal(err)
	}
	if c := a.settings.Get().Clash; c.AllowLAN || c.Mode != "global" {
		t.Fatal("legacy server settings should change mode, not open the laptop's proxy")
	}
	before := snapshot()
	if _, err := a.changeSettings(t.Context(), []byte(`{"clash":{"allowLan":true}}`)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, snapshot()) || a.syncer.status.Pending {
		t.Error("local LAN switch triggered a sync change")
	}
	for _, data := range []string{`{"clash":{"allowLan":false}}`, `{"CLASH":{"ALLOWLAN":false}}`, `{"clash":{"allowLan":null}}`, `{"clash":null}`} {
		if err := src.Apply(t.Context(), map[string][]byte{pathSettings: []byte(data)}); err != nil {
			t.Fatal(err)
		}
		if !a.settings.Get().Clash.AllowLAN {
			t.Fatalf("server's local listener reset by %s", data)
		}
	}
	snap := cloudsync.Snapshot{Files: map[string][]byte{pathSettings: []byte(`{"clash":{"allowLan":false,"mode":"rule"}}`)}}
	if err := a.restoreSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	if c := a.settings.Get().Clash; !c.AllowLAN || c.Mode != "rule" {
		t.Fatal("legacy backup must restore shared settings without changing the local listener")
	}
}

func TestLANListenerNotReintroducedByMerge(t *testing.T) {
	base := []byte(`{"clash":{"mode":"rule"}}`)
	local := []byte(`{"clash":{"mode":"global"}}`)
	remote := []byte(`{"clash":{"mode":"rule","allowLan":true,"ipv6":true}}`)
	merged, ok := (appSource{}).Merge(pathSettings, base, local, remote, true)
	want := canonical(map[string]any{"clash": map[string]any{"mode": "global", "ipv6": true}})
	if !ok || !bytes.Equal(merged, want) {
		t.Fatalf("unexpected merged settings: %s", merged)
	}
}

// itemJSON is a profile item as sync stores it, with content.
func itemJSON(name string, updated, traffic int64, content string) []byte {
	meta := profiles.Profile{
		UID: "x", Type: profiles.TypeRemote, Name: name,
		URL: "https://example.com/sub", Updated: updated,
		Usage: &profiles.Usage{Download: traffic}, Size: len(content),
	}
	return canonical(itemFile{Meta: meta, Content: []byte(content)})
}

// Two devices that refresh the same subscription at about the same time hold
// the same content and differ only in what the fetch reported; that is not a
// conflict, but edits on either side still merge field by field.
func TestProfileItemMerge(t *testing.T) {
	base := itemJSON("Sub", 100, 1, "cfg")
	local := itemJSON("My Sub", 200, 2, "cfg")
	remote := itemJSON("Sub", 210, 3, "cfg")
	out, ok := (appSource{}).Merge(itemPrefix+"x", base, local, remote, true)
	if !ok {
		t.Fatal("the versions did not merge")
	}
	var got itemFile
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.Meta.Name != "My Sub" || got.Meta.Updated != 210 || got.Meta.Usage.Download != 3 || string(got.Content) != "cfg" {
		t.Fatalf("merged %s", out)
	}
	// The merged data is what the next snapshot hashes: same bytes, so the
	// merge does not read as a change of its own.
	if !bytes.Equal(canonical(got), out) {
		t.Fatalf("the merge is not canonical:\n%s\n%s", out, canonical(got))
	}

	// Contents that differ are a real conflict: the user chooses.
	if _, ok := (appSource{}).Merge(itemPrefix+"x", base, local, itemJSON("Sub", 210, 3, "other"), true); ok {
		t.Fatal("versions with different contents merged")
	}
}
