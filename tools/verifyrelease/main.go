// Command verifyrelease checks the files destined for the updater before
// a draft can be published. It never needs the private signing key.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type config struct {
	Version, Slug string
	Updates       struct{ PublicKey, GitHub string }
}

type manifest struct {
	Version, URL, Signature string
	Size                    int64
}

func verify(dir, target string, cfg config, key ed25519.PublicKey) error {
	data, err := os.ReadFile(filepath.Join(dir, "update-"+target+".json"))
	if err != nil {
		return err
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	name := cfg.Slug + "-" + cfg.Version + "-" + target + ".tar.gz"
	want := "https://github.com/" + cfg.Updates.GitHub + "/releases/download/" + url.PathEscape("v"+cfg.Version) + "/" + url.PathEscape(name)
	if m.Version != cfg.Version || m.URL != want || m.Size <= 0 {
		return errors.New("unexpected update version, size or archive URL")
	}
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	defer f.Close()
	sum := sha256.New()
	n, err := io.Copy(sum, f)
	if err != nil || n != m.Size {
		return errors.New("update size mismatch")
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, sum.Sum(nil), sig) {
		return errors.New("invalid update signature")
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: verifyrelease os/arch[,os/arch...]")
	}
	data, err := os.ReadFile("mygo.json")
	if err != nil {
		log.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Fatal(err)
	}
	key, err := base64.StdEncoding.DecodeString(cfg.Updates.PublicKey)
	if err != nil {
		log.Fatal(err)
	}
	for _, platform := range strings.Split(os.Args[1], ",") {
		target := strings.ReplaceAll(platform, "/", "-")
		if err := verify(filepath.Join("build", target), target, cfg, key); err != nil {
			log.Fatalf("%s: %v", target, err)
		}
		fmt.Println("verified", target, cfg.Version)
	}
}
