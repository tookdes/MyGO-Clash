package easynet

import (
	"archive/zip"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestEasyTierReleaseLayout(t *testing.T) {
	for _, platform := range []string{"windows", "linux", "darwin"} {
		for _, arch := range []string{"amd64", "arm64"} {
			a, ok := releaseFor(platform, arch)
			if !ok || len(a.digest) != 64 {
				t.Fatalf("missing %s/%s release", platform, arch)
			}
			if platform == "windows" && !slices.Equal(a.dlls, []string{"wintun.dll", "Packet.dll"}) {
				t.Fatal(a.files())
			}
			if platform == "linux" && !strings.HasPrefix(a.zip, "easytier-linux-") {
				t.Fatal(a.zip)
			}
		}
	}
	if _, ok := releaseFor("linux", "386"); ok {
		t.Fatal("unexpected release")
	}
	a, _ := releaseFor("windows", "amd64")
	for _, broken := range []string{"", "missing", "duplicate", "wrongdir"} {
		dir := t.TempDir()
		file := filepath.Join(dir, "package.zip")
		f, err := os.Create(file)
		if err != nil {
			t.Fatal(err)
		}
		z := zip.NewWriter(f)
		add := func(path string) {
			w, err := z.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte("fixture")); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range a.files() {
			if name == "wintun.dll" {
				switch broken {
				case "missing":
					continue
				case "duplicate":
					add(a.zip + "/" + name)
				case "wrongdir":
					add("other/" + name)
					continue
				}
			}
			add(a.zip + "/" + name)
		}
		add(a.zip + "/easytier-web.exe")
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		err = extractBinaries(file, dir, a)
		if (err == nil) != (broken == "") {
			t.Fatalf("case %q: %v", broken, err)
		}
		if broken == "" {
			if !a.installed(dir) {
				t.Fatal("complete package not recognized")
			}
			if _, err := os.Stat(filepath.Join(dir, "easytier-web.exe")); !os.IsNotExist(err) {
				t.Fatal("unexpected executable extracted")
			}
			if err := os.Remove(filepath.Join(dir, "Packet.dll")); err != nil {
				t.Fatal(err)
			}
			if a.installed(dir) {
				t.Fatal("accepted incomplete install from older release")
			}
		}
	}
}

func TestEasyTierFetchVerification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large" {
			w.Header().Set("Content-Length", fmt.Sprint(maxArchiveBytes+1))
			w.WriteHeader(200)
			return
		}
		if r.Host != "release.invalid" {
			t.Error("did not use proxy")
		}
		_, _ = w.Write([]byte("fixture"))
	}))
	defer srv.Close()
	proxy, _ := url.Parse(srv.URL)
	dst := filepath.Join(t.TempDir(), "pkg")
	sha := fmt.Sprintf("%x", sha256.Sum256([]byte("fixture")))
	if err := fetchRelease(t.Context(), "http://release.invalid/pkg", dst, sha, proxy); err != nil {
		t.Fatal(err)
	}
	if err := fetchRelease(t.Context(), "http://release.invalid/pkg", dst, "wrong", proxy); err == nil {
		t.Fatal("accepted wrong digest")
	}
	if err := fetchRelease(t.Context(), srv.URL+"/large", dst, sha, nil); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("oversized download: %v", err)
	}
}
