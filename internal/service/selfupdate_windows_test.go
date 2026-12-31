package service

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsApplyBusyAndRollback(t *testing.T) {
	p := Paths{Bin: filepath.Join(t.TempDir(), "service.exe")}
	staged := stagedPath(p)
	old := p.Bin + ".old"
	for path, data := range map[string]string{p.Bin: "running", old: "stale", staged: "new"} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(path, want string) {
		t.Helper()
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Fatalf("%s: %q, %v", path, data, err)
		}
	}
	if err := applyStaged(staged+".missing", p.Bin); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing candidate: %v", err)
	}
	check(p.Bin, "running")
	// Hold a handle without FILE_SHARE_DELETE during the second rename.
	f, err := os.Open(staged)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	timer := time.AfterFunc(100*time.Millisecond, func() { f.Close() })
	defer timer.Stop()
	if err := apply(p); err != nil {
		t.Fatal(err)
	}
	check(p.Bin, "new")
	check(old, "running")
}
