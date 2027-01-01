package secure

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// No test in this file needs a session bus or the system credential store.
type testKeyring struct {
	key []byte
	err error
}

func (k *testKeyring) Get(string) ([]byte, error) { return k.key, k.err }
func (k *testKeyring) Set(_ string, b []byte) error {
	k.key, k.err = bytes.Clone(b), nil
	return nil
}
func (k *testKeyring) Delete(string) error { panic("unexpected key deletion") }
func (k *testKeyring) Name() string        { return "test" }
func (k *testKeyring) Secure() bool        { return true }

func TestMissingKeyCannotReinitializeData(t *testing.T) {
	old, _ := NewSealer(RandomBytes(keySize), nil)
	settings, _ := json.Marshal(map[string]any{"easyTierConfigs": map[string][]byte{"home": old.Seal([]byte("config"), "easytier/config/home")}})
	for path, data := range map[string][]byte{
		"settings.json":                        settings,
		"secrets.bin":                          old.Seal([]byte("{}"), secretsLabel),
		"profiles/index.bin":                   old.Seal([]byte("{}"), "profiles/index"),
		"profiles/orphan.bin":                  old.Seal([]byte("item"), "profiles/item/orphan"),
		"tailscale-home.bin":                   old.Seal([]byte("state"), "tailscale/state"),
		"sync/state.bin":                       old.Seal(nil, "sync/state"),
		"backups/local.bin":                    old.Seal(nil, "backup/local"),
		"settings.json.pre-repair-unknown.bak": old.Seal(nil, "settings/pre-repair"),
		".keyring-master-key.dpapi":            []byte("protected"),
		checkFile:                              []byte("broken"),
	} {
		t.Run(path, func(t *testing.T) {
			file := fileKeyring{t.TempDir()}
			name := filepath.Join(file.dir, path)
			if err := WriteFileAtomic(name, data, 0600); err != nil {
				t.Fatal(err)
			}
			for _, reason := range []error{errNoSecretService, ErrNotFound, errors.New("locked")} {
				kr := &testKeyring{err: reason}
				if _, err := openWithKeyrings(kr, file); err == nil || kr.key != nil {
					t.Fatal("created another system key", reason)
				}
			}
			t.Setenv("MYGO_CLASH_KEYRING", "file")
			if _, err := Open("test", file.dir); err == nil {
				t.Fatal("forced file bypassed existing data")
			}
			if _, err := file.Get(masterAccount); !errors.Is(err, ErrNotFound) {
				t.Fatal("created a file master key", err)
			}
			if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, data) {
				t.Fatal("changed protected data", err)
			}
		})
	}
}

func TestTemporaryOutageAndWrongKey(t *testing.T) {
	file := fileKeyring{t.TempDir()}
	system := &testKeyring{err: ErrNotFound}
	original, err := openWithKeyrings(system, file)
	if err != nil {
		t.Fatal(err)
	}
	unavailable := &testKeyring{err: errNoSecretService}
	if _, err := openWithKeyrings(unavailable, file); err == nil {
		t.Fatal("temporary loss of service created another key")
	}
	wrong := RandomBytes(keySize)
	if err := file.Set(masterAccount, wrong); err != nil {
		t.Fatal(err)
	}
	if _, err := openWithKeyrings(unavailable, file); err == nil {
		t.Fatal("used a stale file key")
	}
	if err := file.Set(masterAccount, original.key); !errors.Is(err, os.ErrExist) {
		t.Fatal("overwrote an existing file key", err)
	}
	if got, err := openWithKeyrings(system, file); err != nil || !bytes.Equal(got.key, original.key) {
		t.Fatal("lost original system key", err)
	}
	if got, err := file.Get(masterAccount); err != nil || !bytes.Equal(got, wrong) {
		t.Fatal("replaced stale file key", err)
	}
}

func TestNewHeadlessInstallKeepsItsKey(t *testing.T) {
	file := fileKeyring{t.TempDir()}
	for _, sub := range []string{"profiles", "core", "backups", "sync", "cache", "logs"} {
		if err := os.Mkdir(filepath.Join(file.dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := openWithKeyrings(&testKeyring{err: errors.New("locked")}, file); err == nil {
		t.Fatal("treated a locked keyring as absent")
	}
	first, err := openWithKeyrings(&testKeyring{err: errNoSecretService}, file)
	if err != nil || first.Keyring().Secure() {
		t.Fatal("cannot set up a clean headless install", err)
	}
	for _, k := range []*testKeyring{{key: RandomBytes(keySize)}, {err: ErrNotFound}, {err: errNoSecretService}} {
		got, err := openWithKeyrings(k, file)
		if err != nil || !bytes.Equal(got.key, first.key) {
			t.Fatal("switched master key", err)
		}
	}
}

func TestLegacyKeyVerifiedBeforeRecording(t *testing.T) {
	file := fileKeyring{t.TempDir()}
	original, _ := NewSealer(RandomBytes(keySize), nil)
	if err := original.WriteFile(filepath.Join(file.dir, "profiles/index.bin"), []byte("{}"), "profiles/index"); err != nil {
		t.Fatal(err)
	}
	if err := file.Set(masterAccount, RandomBytes(keySize)); err != nil {
		t.Fatal(err)
	}
	if _, err := openWithKeyrings(&testKeyring{err: errNoSecretService}, file); err == nil {
		t.Fatal("accepted wrong legacy key")
	}
	if _, err := os.Stat(filepath.Join(file.dir, checkFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("recorded wrong legacy key")
	}
	if _, err := openWithKeyrings(&testKeyring{key: original.key}, file); err != nil {
		t.Fatal(err)
	}
}
