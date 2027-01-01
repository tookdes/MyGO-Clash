package coreapi

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestLocalPipeOwners(t *testing.T) {
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := me.User.Sid
	for _, suffix := range []string{"-abcdef123456", "-SERVICE", "-service-core"} {
		t.Run(suffix, func(t *testing.T) {
			addr := `\\.\pipe\muse-test-` + rand.Text() + suffix
			// Match the sidecar's token-default ownership, including elevated tokens.
			sddl := "D:PAI(A;OICI;GWGR;;;" + sid.String() + ")(A;OICI;GWGR;;;SY)"
			if suffix != "-abcdef123456" && sid.IsWellKnown(windows.WinLocalSystemSid) {
				sddl = "O:SY" + sddl
			}
			sd, err := windows.SecurityDescriptorFromString(sddl)
			if err != nil {
				t.Fatal(err)
			}
			// A newly created instance already accepts a client. We need only
			// its identity, not I/O: a rejected client can disconnect before an
			// async Accept finishes, racing the listener's Close and retry.
			name, err := windows.UTF16PtrFromString(addr)
			if err != nil {
				t.Fatal(err)
			}
			sa := windows.SecurityAttributes{SecurityDescriptor: sd}
			sa.Length = uint32(unsafe.Sizeof(sa))
			server, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
				windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, &sa)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(server)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			c, err := Dial(ctx, addr)
			if c != nil {
				c.Close()
			}
			if suffix != "-abcdef123456" && !sid.IsWellKnown(windows.WinLocalSystemSid) {
				if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
					t.Fatalf("non-SYSTEM service pipe: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}
