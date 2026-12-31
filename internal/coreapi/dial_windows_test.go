package coreapi

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/metacubex/wireguard-go/ipc/namedpipe"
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
			ln, err := (&namedpipe.ListenConfig{SecurityDescriptor: sd}).Listen(addr)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			done := make(chan struct{})
			defer close(done)
			go func() {
				if c, err := ln.Accept(); err == nil {
					<-done
					c.Close()
				}
			}()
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
