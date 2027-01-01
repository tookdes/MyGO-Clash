package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

func TestRecoverLegacyRouting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	raw := []byte(`{
		"unknown":true,"accent":"bad","tun":{"mtu":1,"routeExcludeAddress":["10.0.0.0/8","bad","::1/128"]},
		"proxySequences":[
			{"group":"bad","profileUid":"p","order":["x"],"enabled":true,"testUrl":"file:///bad"},
			{"group":"dup","profileUid":"p","order":["x"],"enabled":true},
			{"group":"dup","profileUid":"p","order":[],"enabled":true},
			{"group":"good","profileUid":"p","order":["x","y"],"enabled":true}],
		"proxyChains":[{"match":" ","through":"a"},{"match":"ok","through":"b","enabled":true}],
		"easyTier":{"mode":"external","priority":"bad","active":"bad/id","profiles":[{"id":"bad/id"},{"id":"ok"}]},
		"sync":{"enabled":true,"url":"http://insecure.invalid"},
		"tailscale":{"mode":"embedded","active":"bad","profiles":[{"id":"bad","controlUrl":"invalid"},{"id":"ok"}]}
	}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		store, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		_, st, err := store.Patch([]byte(`{"theme":"dark"}`))
		if err != nil || st.Theme != "dark" || st.Sync.Enabled || st.Tailscale.Mode != "off" || st.Tailscale.Active != "ok" {
			t.Fatal("unrelated settings locked or invalid endpoints active", err)
		}
		if !slices.Equal(st.Tun.RouteExcludeAddress, []string{"10.0.0.0/8", "::1/128"}) || len(st.ProxyChains) != 1 || st.ProxyChains[0].Match != "ok" {
			t.Fatal("lost valid routing settings")
		}
		r := st.ProxySequences
		if len(r) != 3 || !r[0].Enabled || !r[1].Enabled || len(r[0].Order)+len(r[1].Order) != 0 || !slices.Equal(r[2].Order, []string{"x", "y"}) {
			t.Fatal("priority restriction removed or valid rule lost", r)
		}
		if e := st.EasyTier; e.Mode != "off" || e.Priority != "ask" || len(e.Profiles) != 1 || e.Profiles[0].ID != "ok" {
			t.Fatal("bad mesh recovery", e)
		}
		for _, patch := range []string{
			`{"proxyChains":[{"match":"x","through":" "}]}`,
			`{"proxyChains":[{"match":"x","through":"a","replace":true}]}`,
			`{"proxySequences":[{"profileUid":"p","group":"new","enabled":true}]}`,
			`{"proxySequences":[{"profileUid":"p","group":"bad","order":["x","x"]}]}`,
			`{"easyTier":{"priority":"bad"}}`, `{"easyTier":{"profiles":[{"id":"x","rpcPortal":"*:80"}]}}`,
		} {
			if store.ValidatePatch([]byte(patch)) == nil {
				t.Fatal("validated", patch)
			}
			if _, _, err := store.Patch([]byte(patch)); err == nil {
				t.Fatal("accepted", patch)
			}
		}
	}
	files, err := filepath.Glob(path + ".pre-repair-*.bak")
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if b, err := os.ReadFile(files[0]); err != nil || !bytes.Equal(b, raw) {
		t.Fatal("original not recoverable", err)
	}
}

func TestArchiveRetentionOnlyPrunesVerifiedOriginals(t *testing.T) {
	key, _ := secure.NewSealer(secure.RandomBytes(32), nil)
	other, _ := secure.NewSealer(secure.RandomBytes(32), nil)
	for _, sealer := range []*secure.Sealer{nil, key} {
		path := filepath.Join(t.TempDir(), "settings.json")
		foreign := []byte(`{"other":true}`)
		untouched := map[string][]byte{
			path + ".pre-repair-manual.bak":                                               []byte("user file"),
			fmt.Sprintf("%s.pre-repair-%x.bak", path, sha256.Sum256(foreign)):             other.Seal(foreign, recoveryLabel),
			fmt.Sprintf("%s.pre-repair-%x.bak", path, sha256.Sum256(nil)):                 []byte("damaged"),
			fmt.Sprintf("%s.pre-repair-%x.bak", path, sha256.Sum256([]byte("different"))): key.Seal(foreign, recoveryLabel),
		}
		for name, data := range untouched {
			if err := os.WriteFile(name, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		for i := range recoveryKeep * 3 {
			raw := []byte(fmt.Sprintf(`{"accent":"bad","future":{"n":%d},"theme":"dark"}`, i))
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			s, err := LoadWithSealer(path, sealer)
			if err != nil || s.Get().Theme != "dark" {
				t.Fatal("failed to repair", err)
			}
			current := fmt.Sprintf("%s.pre-repair-%x.bak", path, sha256.Sum256(raw))
			if got, err := s.readOriginal(current); err != nil || !bytes.Equal(got, raw) {
				t.Fatal("lost original bytes or unknown field", err)
			}
		}
		files, err := filepath.Glob(path + ".pre-repair-*.bak")
		if err != nil || len(files) != len(untouched)+recoveryKeep {
			t.Fatal("unbounded or over-pruned archives", len(files), err)
		}
		for name, data := range untouched {
			if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, data) {
				t.Fatal("damaged an unverified backup", name, err)
			}
		}
	}
}

func TestArchiveFailureDoesNotRewriteOriginal(t *testing.T) {
	// The settings name fits, its archive name exceeds the component limit.
	path := filepath.Join(t.TempDir(), strings.Repeat("s", 200))
	raw := []byte(`{"accent":"bad","unknown":true}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("saved without a backup")
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, raw) {
		t.Fatal("lost the original after backup failure", err)
	}
}

func TestProtectedProfilesNeverDroppedByRepair(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s, _ := secure.NewSealer(secure.RandomBytes(32), nil)
	for _, profiles := range []string{
		`{"id":"bad/id","configToml":"original"}`,
		`{"id":"dup"},{"id":"dup","configToml":"original"}`,
		`{"id":"dup","configToml":"original"},{"id":"dup"}`,
	} {
		raw := []byte(`{"easyTier":{"profiles":[` + profiles + `]}}`)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadWithSealer(path, s); err == nil {
			t.Fatal("ambiguous migration accepted", profiles)
		}
		if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, raw) {
			t.Fatal("rewrote ambiguous profiles", err)
		}
	}
}

func TestUnsafeIntervalsAndTestURLs(t *testing.T) {
	st, defaults := Defaults(), Defaults()
	st.Latency.AutoCheckMinutes, st.Lightweight.DelayMinutes, st.Sync.IntervalMinutes = maxMinutes+1, maxMinutes+1, maxMinutes+1
	st.Clash.GeoUpdateInterval, st.Backup.AutoIntervalHours = maxHours+1, maxHours+1
	if err := st.Normalize(); err != nil || st.Latency.AutoCheckMinutes != defaults.Latency.AutoCheckMinutes ||
		st.Lightweight.DelayMinutes != defaults.Lightweight.DelayMinutes || st.Sync.IntervalMinutes != 0 ||
		st.Clash.GeoUpdateInterval != 0 || st.Backup.AutoIntervalHours != 0 {
		t.Fatal("unsafe schedule", err)
	}
	for _, raw := range []string{"https:opaque", "http://:80/", "https://user:secret@example.invalid"} {
		st.Latency.URL = raw
		if err := st.Normalize(); err == nil {
			t.Fatal("unsafe test URL", raw)
		}
	}
}

func TestRecoveryProtectsOriginal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	key, _ := secure.NewSealer(secure.RandomBytes(32), nil)
	raw := []byte(`{"accent":"invalid","easyTier":{"mode":"external","active":"a","profiles":[{"id":"a","configToml":"marker","rpcPortal":"*:1"}]}}`)
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write(path, raw)
	store, err := LoadWithSealer(path, key)
	if err != nil || store.Get().EasyTier.Mode != "off" || store.Get().EasyTier.ActiveProfile().ConfigTOML != "marker" {
		t.Fatal("lost protected profile or started invalid mesh", err)
	}
	files, _ := filepath.Glob(path + ".pre-repair-*.bak")
	if len(files) != 1 || bytes.Contains(read(files[0]), []byte("marker")) || bytes.Contains(read(path), []byte("marker")) {
		t.Fatal("missing backup or plaintext leak")
	}
	if restored, err := key.ReadFile(files[0], recoveryLabel); err != nil || !bytes.Equal(restored, raw) {
		t.Fatal("cannot recover sealed original", err)
	}
	var disk diskSettings
	if err := json.Unmarshal(read(path), &disk); err != nil {
		t.Fatal(err)
	}
	disk.EasyTier.Profiles = append(disk.EasyTier.Profiles, EasyTierProfile{ID: "a"})
	ambiguous, _ := json.Marshal(disk)
	write(files[0], []byte("corrupt"))
	foreign, _ := secure.NewSealer(secure.RandomBytes(32), nil)
	other := fmt.Sprintf("%s.pre-repair-%x-1.bak", path, sha256.Sum256(raw))
	blob := foreign.Seal(raw, recoveryLabel)
	write(other, blob)
	for range 2 {
		write(path, raw)
		if _, err := LoadWithSealer(path, key); err != nil {
			t.Fatal("collision blocked recovery", err)
		}
		matches, _ := filepath.Glob(path + ".pre-repair-*.bak")
		if len(matches) != 3 || string(read(files[0])) != "corrupt" || !bytes.Equal(read(other), blob) {
			t.Fatal("damaged foreign backup or did not reuse alternate name")
		}
		alternate := fmt.Sprintf("%s.pre-repair-%x-2.bak", path, sha256.Sum256(raw))
		if b, err := key.ReadFile(alternate, recoveryLabel); err != nil || !bytes.Equal(b, raw) {
			t.Fatal("alternate archive not recoverable", err)
		}
	}
	for _, b := range [][]byte{ambiguous, []byte(`null`), []byte(`{"accent":`)} {
		write(path, b)
		if _, err := LoadWithSealer(path, key); err == nil || !bytes.Equal(b, read(path)) || string(read(files[0])) != "corrupt" {
			t.Fatal("damaged existing file or archive")
		}
	}
}
