//go:build !windows

package app

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func startupSocket(t *testing.T) (string, net.Listener) {
	t.Helper()
	// Keep the path short enough for macOS sockaddr_un.
	dir, err := os.MkdirTemp("", "mc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	return sock, ln
}
