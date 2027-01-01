package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
)

func syncSubscription(name string) []byte {
	return []byte("proxies: [{name: '" + name + "', type: socks5, server: 192.0.2.1, port: 1080}]\n")
}

func offlineProfileApp(t *testing.T) (*App, string) {
	t.Helper()
	a := newDashTestApp(t)
	a.core = &coremgr.Manager{}
	a.ts = &tailscaleManager{a: a}
	a.et = &easyTierManager{a: a}
	dir := t.TempDir()
	var err error
	a.sealer, err = secure.NewSealer(secure.RandomBytes(32), nil)
	if err != nil {
		t.Fatal(err)
	}
	a.profiles, err = profiles.Open(dir, a.sealer)
	if err != nil {
		t.Fatal(err)
	}
	p := profiles.Profile{UID: "local", Type: profiles.TypeRemote, URL: "synthetic", Updated: 2, Size: 8}
	if err := a.profiles.UpsertItem(&p, p.UID, []byte("original")); err != nil {
		t.Fatal(err)
	}
	return a, filepath.Join(dir, "local.bin")
}

func TestSyncRejectsDamagedProfileBodies(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
		size int
	}{{"missing", nil, 8}, {"empty", []byte{}, 0}, {"whitespace", []byte(" \t\n"), 3}, {"truncated", []byte("orig"), 8}} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := offlineProfileApp(t)
			p := profiles.Profile{UID: "local", Type: profiles.TypeLocal, Size: tc.size}
			changes := map[string][]byte{itemPrefix + p.UID: canonical(itemFile{Meta: p, Content: tc.body})}
			src := appSource{a: a}
			if _, err := src.KeepBoth(t.Context(), itemPrefix+p.UID, changes[itemPrefix+p.UID], "other"); err == nil {
				t.Error("copied damaged conflict")
			}
			if err := src.Apply(t.Context(), changes); err == nil {
				t.Error("accepted damaged item")
			}
			if data, err := a.profiles.Content(p.UID); err != nil || string(data) != "original" {
				t.Errorf("original overwritten: %q, %v", data, err)
			}
			other, file := offlineProfileApp(t)
			if tc.body == nil {
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(file, tc.body, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := (appSource{a: other}).snapshot(map[string]bool{"profiles": true}); err == nil {
				t.Error("exported damaged profile")
			}
		})
	}
}

func TestRestoreRejectsDamagedReplacement(t *testing.T) {
	p := profiles.Profile{UID: "replacement", Type: profiles.TypeRemote, URL: "synthetic", Updated: 3, Size: 8}
	for _, files := range []map[string][]byte{
		{itemPrefix + "local": nil},
		{pathOrder: canonical([]string{p.UID}), itemPrefix + p.UID: canonical(itemFile{Meta: p})},
	} {
		a, _ := offlineProfileApp(t)
		if err := a.restoreSnapshot(t.Context(), cloudsync.Snapshot{Files: files}); err == nil {
			t.Error("accepted damaged backup")
		}
		if data, err := a.profiles.Content("local"); err != nil || string(data) != "original" {
			t.Errorf("lost original: %q, %v", data, err)
		}
	}
}

func TestSyncChecksWholeBatchBeforeReplacingProfile(t *testing.T) {
	for _, bad := range []string{`null`, `{`, `{"clash":{"mixedPort":-1}}`, `{"clash":{"mode":123}}`} {
		a, _ := offlineProfileApp(t)
		p := profiles.Profile{UID: "local", Type: profiles.TypeRemote, URL: "synthetic"}
		err := (appSource{a: a}).Apply(t.Context(), map[string][]byte{
			itemPrefix + p.UID: canonical(itemFile{Meta: p, Content: syncSubscription("new")}), pathSettings: []byte(bad),
		})
		if err == nil {
			t.Errorf("accepted invalid settings %s", bad)
		}
		if data, err := a.profiles.Content("local"); err != nil || string(data) != "original" {
			t.Errorf("profile changed before rejecting %s: %q %v", bad, data, err)
		}
	}
}

func TestSyncDoesNotChangeLocalTakeover(t *testing.T) {
	a, _ := offlineProfileApp(t)
	if _, _, err := a.settings.Update(func(s *config.Settings) {
		s.SystemProxy.Enabled = true
		s.Tun.Enabled = true
		s.Clash.Interface = "local-only"
	}); err != nil {
		t.Fatal(err)
	}
	// A previous client or old backup can contain device-specific fields.
	a.setSysProxy = func(sysproxy.Proxy) error { t.Error("unexpected OS write"); return nil }
	for _, raw := range []string{`{"SystemProxy":{"ENABLED":false},"Tun":{"enabled":false},"clash":{"Interface":"remote"}}`, `{"systemProxy":null,"tun":null}`} {
		if err := (appSource{a: a}).Apply(t.Context(), map[string][]byte{pathSettings: []byte(raw)}); err != nil {
			t.Fatal(err)
		}
		if s := a.settings.Get(); !s.SystemProxy.Enabled || !s.Tun.Enabled || s.Clash.Interface != "local-only" {
			t.Fatal("remote changed this device's route")
		}
	}
}

func TestSyncRejectsInvalidSiblingBeforeWriting(t *testing.T) {
	for _, bad := range []struct {
		path string
		data []byte
	}{
		{itemPrefix + "LOCAL", canonical(itemFile{Meta: profiles.Profile{UID: "LOCAL", Type: profiles.TypeLocal}, Content: []byte("new")})},
		{itemPrefix + "bad.uid", nil}, {itemPrefix + profiles.GlobalRules, nil},
		{usagePrefix + "other", []byte(`{"usage":null}`)},
	} {
		a, _ := offlineProfileApp(t)
		a.dirs.Sync = t.TempDir()
		p := profiles.Profile{UID: "local", Type: profiles.TypeRemote, URL: "synthetic"}
		err := (appSource{a: a}).Apply(t.Context(), map[string][]byte{
			itemPrefix + p.UID: canonical(itemFile{Meta: p, Content: syncSubscription("new")}), bad.path: bad.data,
		})
		if err == nil {
			t.Errorf("accepted %s", bad.path)
		}
		if data, err := a.profiles.Content("local"); err != nil || string(data) != "original" {
			t.Errorf("overwritten before rejecting %s", bad.path)
		}
	}
}

func TestSyncUnreadableUsageIsNotADeletion(t *testing.T) {
	a, _ := offlineProfileApp(t)
	a.dirs.Sync = t.TempDir()
	src := appSource{a: a}
	cats := map[string]bool{"stats": true}
	if _, err := src.snapshot(cats); err != nil {
		t.Fatal("missing initial mirror", err)
	}
	if err := os.MkdirAll(filepath.Join(a.remoteUsageDir(), "other.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := src.snapshot(cats); err == nil {
		t.Fatal("unreadable statistics omitted from outgoing snapshot")
	}
}

func TestRestoreSameURLReplacement(t *testing.T) {
	a, _ := offlineProfileApp(t)
	p := profiles.Profile{UID: "older", Type: profiles.TypeRemote, URL: "synthetic", Updated: 1}
	snap := cloudsync.Snapshot{Files: map[string][]byte{
		pathOrder:          canonical([]string{p.UID}),
		itemPrefix + p.UID: canonical(itemFile{Meta: p, Content: []byte("proxies: []")}),
	}}
	if err := a.restoreSnapshot(t.Context(), snap); err == nil {
		t.Fatal("accepted a backup with no subscription exits")
	}
	if data, err := a.profiles.Content("local"); err != nil || string(data) != "original" {
		t.Fatal("damaged same-URL backup displaced the original", err)
	}
	if _, err := a.profiles.Get(p.UID); err == nil {
		t.Fatal("invalid subscription saved before validation")
	}
	content := syncSubscription("older")
	snap.Files[itemPrefix+p.UID] = canonical(itemFile{Meta: p, Content: content})
	if err := a.restoreSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	if data, err := a.profiles.Content(p.UID); err != nil || string(data) != string(content) {
		t.Errorf("missing replacement: %q, %v", data, err)
	}
	if _, err := a.profiles.Get("local"); err == nil {
		t.Error("obsolete item retained")
	}
}
