package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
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
	for _, b := range [][]byte{raw, ambiguous, []byte(`null`), []byte(`{"accent":`)} {
		write(path, b)
		if _, err := LoadWithSealer(path, key); err == nil || !bytes.Equal(b, read(path)) || string(read(files[0])) != "corrupt" {
			t.Fatal("damaged existing file or archive")
		}
	}
}
