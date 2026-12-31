package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReplaceServiceFile(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "service")
	if err := os.WriteFile(dst, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(dst, iotest.ErrReader(os.ErrPermission), 0o755); !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dst); err != nil || string(b) != "old" {
		t.Fatalf("lost original: %q %v", b, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("staging files: %v %v", entries, err)
	}
	src := filepath.Join(dir, "source")
	if err := os.WriteFile(src, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyExecutable(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dst); err != nil || string(b) != "new" {
		t.Fatalf("replacement: %q %v", b, err)
	}
}

func TestServiceInstallLinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{target, dir} {
		link := path + "-link"
		if path == dir {
			link = filepath.Join(dir, "dir-link")
		}
		if err := os.Symlink(path, link); err != nil {
			t.Skip(err)
		}
		if path == target && copyExecutable(link, filepath.Join(dir, "copy")) == nil {
			t.Fatal("accepted executable symlink")
		}
		if path == dir {
			link = filepath.Join(link, "target")
		}
		if err := replaceFile(link, strings.NewReader("new"), 0o644); err == nil {
			t.Fatal("accepted link")
		}
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "old" {
		t.Fatalf("modified target: %q %v", b, err)
	}
}
