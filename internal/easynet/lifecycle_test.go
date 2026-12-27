package easynet

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestExternalRetriesIdenticalConfigAfterDownloadFailure(t *testing.T) {
	if _, ok := easyTierAssets(); !ok {
		t.Skip("no release downloader for this platform")
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	t.Setenv(easyTierMirrorEnv, srv.URL+"/")
	e := NewExternal(t.TempDir())
	defer e.Close()
	cfg := &coreapi.EasyTierConfig{Enabled: true, External: true, ConfigTOML: "hostname = 'lab'"}
	for i := int32(1); i <= 2; i++ {
		if err := e.Configure(cfg); err != nil {
			t.Fatal(err)
		}
		select {
		case <-e.done:
		case <-time.After(5 * time.Second):
			t.Fatal("download did not finish")
		}
		if calls.Load() != i || e.Status().BackendState != "Stopped" || e.Status().Error == "" {
			t.Fatalf("attempt %d: %d requests, status %+v", i, calls.Load(), e.Status())
		}
	}
}

func TestExternalClearsOldRuntimeConfig(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{runtimeConfig, runtimeConfig + ".tmp", ".tmp-" + runtimeConfig + "-12345", "user.toml"} {
		if err := os.WriteFile(filepath.Join(home, name), []byte("test-marker"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e := NewExternal(home)
	defer e.Close()
	files, err := os.ReadDir(home)
	if err != nil || len(files) != 1 || files[0].Name() != "user.toml" {
		t.Fatalf("unexpected cleanup: %v, %v", files, err)
	}
}
