package app

import (
	"crypto/rand"
	"net"
	"os/exec"
	"syscall"
	"testing"

	"github.com/metacubex/wireguard-go/ipc/namedpipe"
	"golang.org/x/sys/windows"

	"github.com/mygo-clash/mygo-clash/internal/service"
)

func configureTestCore(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

func startupAddress(t *testing.T) string {
	t.Helper()
	return `\\.\pipe\mygo-clash-test-` + rand.Text()
}

func startupSocket(t *testing.T) (string, net.Listener) {
	t.Helper()
	// Private test endpoint, never use a service's real address or ACL.
	sock := startupAddress(t)
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;GWGR;;;" + service.CurrentOwner() + ")")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&namedpipe.ListenConfig{SecurityDescriptor: sd}).Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	return sock, ln
}
