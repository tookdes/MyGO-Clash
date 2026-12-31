package secure

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestFallbackKeyBeforeCreation(t *testing.T) {
	primary, fallback := FileKeyring(t.TempDir()), fileKeyring{t.TempDir()}
	key := RandomBytes(32)
	if err := fallback.Set("master-key", key); err != nil {
		t.Fatal(err)
	}
	s, err := openWithKeyrings(primary, fallback)
	if err != nil || !bytes.Equal(s.key, key) {
		t.Fatal("did not reuse fallback", err)
	}
	for _, data := range []string{"%%%", "YQ=="} {
		path := fallback.path("master-key")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := openWithKeyrings(primary, fallback); err == nil {
			t.Fatal("accepted corrupt key")
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != data {
			t.Fatal("overwrote fallback")
		}
		if _, err := primary.Get("master-key"); !errors.Is(err, ErrNotFound) {
			t.Fatal("created a replacement key")
		}
	}
}
