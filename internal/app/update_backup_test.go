package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/paths"
)

func TestBackupFailureDoesNotMarkUpdateComplete(t *testing.T) {
	c := &updateChecker{file: filepath.Join(t.TempDir(), "check.json"), backedUp: "old"}
	c.save()
	before, err := os.ReadFile(c.file)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ensureBackup("new", func() (string, error) { return "", errors.New("full") }); err == nil {
		t.Fatal("failed backup accepted")
	}
	if after, err := os.ReadFile(c.file); err != nil || !bytes.Equal(before, after) || c.backedUp != "old" {
		t.Fatal("failed backup published")
	}
	var count atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if err := c.ensureBackup("new", func() (string, error) { count.Add(1); return "backup.bin", nil }); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if after, err := os.ReadFile(c.file); err != nil || !bytes.Contains(after, []byte(`"backedUp":"new"`)) || count.Load() != 1 {
		t.Fatal("success not recorded exactly once", err, count.Load())
	}
}

func TestRemoteUsageRejectsDamagedReplacement(t *testing.T) {
	a := &App{dirs: paths.Dirs{Sync: t.TempDir()}}
	good := []byte(`{"usage":{"days":{}}}`)
	if err := a.writeRemoteUsage("other", good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{`, `{}`, `{"usage":"bad"}`} {
		if err := a.writeRemoteUsage("other", []byte(bad)); err == nil {
			t.Fatal("invalid replacement accepted")
		}
	}
	if data, err := os.ReadFile(filepath.Join(a.remoteUsageDir(), "other.json")); err != nil || !bytes.Equal(good, data) {
		t.Fatal("lost prior statistics", err)
	}
}
