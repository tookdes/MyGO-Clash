package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyRelease(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{Version: "1.2.5-test.6", Slug: "mygo-clash"}
	cfg.Updates.GitHub = "example/project"
	const name = "mygo-clash-1.2.5-test.6-windows-amd64.tar.gz"
	data := []byte("archive")
	digest := sha256.Sum256(data)
	m := manifest{Version: cfg.Version, URL: "https://github.com/example/project/releases/download/v1.2.5-test.6/" + name, Size: int64(len(data)), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, digest[:]))}
	write := func(name string, body []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(m)
	write("update-windows-amd64.json", b)
	write(name, data)
	if err := verify(dir, "windows-amd64", cfg, pub); err != nil {
		t.Fatal(err)
	}
	if err := verify(dir, "windows-arm64", cfg, pub); err == nil {
		t.Fatal("missing architecture accepted")
	}
	write(name, []byte("changed"))
	if err := verify(dir, "windows-amd64", cfg, pub); err == nil {
		t.Fatal("changed archive accepted")
	}
}
