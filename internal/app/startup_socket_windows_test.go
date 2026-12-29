package app

import (
	"crypto/rand"
	"net"
	"testing"

	"github.com/metacubex/wireguard-go/ipc/namedpipe"
	"golang.org/x/sys/windows"

	"github.com/mygo-clash/mygo-clash/internal/service"
)

func startupSocket(t *testing.T) (string, net.Listener) {
	t.Helper()
	// Private test endpoint, never use a service's real address or ACL.
	sock := `\\.\pipe\mygo-clash-test-` + rand.Text()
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
