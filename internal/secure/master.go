package secure

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	masterAccount = "master-key"
	checkFile     = ".keyring-check"
	checkLabel    = "keyring/master-check"
)

var errNoSecretService = errors.New("Secret Service unavailable")

// Bind the data directory, not the machine or the service name, to its key.
// In particular a headless installation may later acquire a desktop keyring,
// and a temporary outage must not divert an existing installation to a new key.
func openWithKeyrings(primary Keyring, file fileKeyring) (*Sealer, error) {
	proof, err := masterProof(file.dir)
	if err != nil {
		return nil, fmt.Errorf("check existing key store: %w", err)
	}
	key, primaryErr := primary.Get(masterAccount)
	fallback, fileErr := file.Get(masterAccount)
	var s *Sealer
	switch {
	case primaryErr == nil && proof.accepts(key):
		if proof == nil && fileErr == nil && !bytes.Equal(key, fallback) {
			return nil, errors.New("conflicting master keys and no verified key for this directory")
		}
		s, err = NewSealer(key, primary)
	case fileErr == nil && proof.accepts(fallback):
		s, err = NewSealer(fallback, file)
	case primaryErr == nil || fileErr == nil:
		return nil, errors.New("the available master key does not open the existing data; restore the original keyring")
	case !errors.Is(fileErr, ErrNotFound):
		return nil, fmt.Errorf("read the master key from file: %w", fileErr)
	case !errors.Is(primaryErr, ErrNotFound) && !errors.Is(primaryErr, errNoSecretService):
		return nil, fmt.Errorf("read the master key from %s: %w", primary.Name(), primaryErr)
	default:
		if proof != nil {
			return nil, fmt.Errorf("master key missing for existing data; restore the original keyring: %w", primaryErr)
		}
		if err := checkFirstUse(file.dir); err != nil {
			return nil, fmt.Errorf("refusing to create a replacement master key: %w", err)
		}
		if errors.Is(primaryErr, errNoSecretService) {
			primary = file
		}
		key = RandomBytes(keySize)
		if err := primary.Set(masterAccount, key); err != nil {
			return nil, fmt.Errorf("store the master key: %w", err)
		}
		got, readErr := primary.Get(masterAccount)
		if readErr != nil || !bytes.Equal(got, key) {
			return nil, errors.New("cannot verify the newly stored master key")
		}
		s, err = NewSealer(key, primary)
	}
	if err != nil {
		return nil, err
	}
	if proof == nil || proof[0].label != checkLabel {
		if err := CreateFileAtomic(filepath.Join(file.dir, checkFile), s.Seal(nil, checkLabel)); err != nil {
			return nil, fmt.Errorf("record the master key check: %w", err)
		}
	}
	return s, nil
}

type keyProof []keyRecord

type keyRecord struct {
	blob  []byte
	label string
}

func (p keyProof) accepts(key []byte) bool {
	if p == nil {
		return true
	}
	s, err := NewSealer(key, nil)
	if err != nil {
		return false
	}
	for _, record := range p {
		if _, err := s.Unseal(record.blob, record.label); err != nil {
			return false
		}
	}
	return true
}

// Older releases have no check file. Authenticate a live record before any
// component can write with an unverified key. Archives are deliberately not
// authoritative: they may have been copied from another installation.
func masterProof(dir string) (keyProof, error) {
	var proof keyProof
	// Check both live stores even with a marker. A partial restore can
	// leave one behind, and settings migration precedes opening profiles.
	for _, record := range []struct{ name, label string }{
		{checkFile, checkLabel}, {"secrets.bin", secretsLabel}, {"profiles/index.bin", "profiles/index"},
	} {
		path := filepath.Join(dir, record.name)
		blob, err := readRegular(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		proof = append(proof, keyRecord{blob, record.label})
	}
	if proof != nil {
		return proof, nil
	}
	// A partial legacy directory may contain just a profile or per-device
	// state. In that case do not bless a stray file key without checking it.
	for _, sub := range []string{"", "profiles", "sync"} {
		root := filepath.Join(dir, sub)
		entries, err := os.ReadDir(root)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			id, ok := strings.CutSuffix(e.Name(), ".bin")
			if !ok {
				continue
			}
			var label string
			switch {
			case sub == "profiles":
				label = "profiles/item/" + id
				if uid, prev := strings.CutSuffix(id, ".prev"); prev {
					label = "profiles/prev/" + uid
				}
			case sub == "sync" && id == "state":
				label = "sync/state"
			case sub == "" && id == "system-proxy":
				label = "system-proxy/v1/" + runtime.GOOS
			case sub == "" && (id == "tailscale" || strings.HasPrefix(id, "tailscale-")):
				label = "tailscale/state"
			default:
				continue
			}
			blob, err := readRegular(filepath.Join(root, e.Name()))
			return keyProof{{blob, label}}, err
		}
	}
	data, err := readRegular(filepath.Join(dir, "settings.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return nil, errors.New("settings must be an object")
	}
	var disk struct {
		ListenerCredentials []byte
		EasyTierConfigs     map[string][]byte
	}
	if err := json.Unmarshal(data, &disk); err != nil {
		return nil, err
	}
	if disk.ListenerCredentials != nil {
		proof = keyProof{{disk.ListenerCredentials, "settings/listener-credentials"}}
	}
	for id, blob := range disk.EasyTierConfigs {
		proof = append(proof, keyRecord{blob, "easytier/config/" + id})
	}
	return proof, nil
}

func readRegular(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	return os.ReadFile(path)
}

// No recognized proof is not proof of first use: orphaned profiles, backups,
// interrupted writes and unknown data must also prevent key generation. The
// app creates the empty directories and opens its log before calling Open.
func checkFirstUse(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			switch e.Name() {
			case "logs", "cache":
				continue
			case "profiles", "core", "backups", "sync":
				contents, err := os.ReadDir(filepath.Join(dir, e.Name()))
				if err != nil {
					return err
				}
				if len(contents) == 0 {
					continue
				}
			}
		} else if e.Type().IsRegular() && e.Name() == "settings.json" {
			continue
		}
		return fmt.Errorf("existing data in %s", dir)
	}
	return nil
}
