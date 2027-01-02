//go:build !windows

package app

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func configureTestCore(*exec.Cmd) {}

func startupAddress(t *testing.T) string {
	t.Helper()
	// Keep the path short enough for macOS sockaddr_un.
	dir, err := os.MkdirTemp("", "mc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "api")
}

func startupSocket(t *testing.T) (string, net.Listener) {
	t.Helper()
	sock := startupAddress(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	return sock, ln
}
