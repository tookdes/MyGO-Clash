//go:build windows

package service

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"syscall"

	"github.com/metacubex/wireguard-go/ipc/namedpipe"
	"golang.org/x/sys/windows"
)

// coreSDDL lets only SYSTEM and Administrators reach the core's pipe; the
// app reaches the core through the service.
const coreSDDL = "O:SYD:PAI(A;OICI;GWGR;;;SY)(A;OICI;GWGR;;;BA)"

var sidRe = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+)+$`)

func validOwner(owner string) bool {
	if !sidRe.MatchString(owner) {
		return false
	}
	sid, err := windows.StringToSid(owner)
	return err == nil && sid.String() == owner
}

// listen listens on the service's pipe, which only the owner, SYSTEM and
// Administrators may open.
func listen(path, owner string) (net.Listener, error) {
	if !validOwner(owner) {
		return nil, fmt.Errorf("invalid owner %q", owner)
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("O:SYD:PAI(A;OICI;GWGR;;;%s)(A;OICI;GWGR;;;SY)(A;OICI;GWGR;;;BA)", owner))
	if err != nil {
		return nil, err
	}
	return (&namedpipe.ListenConfig{SecurityDescriptor: sd}).Listen(path)
}

func connContext(ctx context.Context, c net.Conn) context.Context {
	pipe, ok := c.(interface{ Handle() windows.Handle })
	var pid uint32
	if !ok || windows.GetNamedPipeClientProcessId(pipe.Handle(), &pid) != nil {
		return ctx
	}
	return context.WithValue(ctx, peerKey{}, Peer{PID: int(pid)})
}

func trackPeer(pid int) (*launchOwner, error) {
	// A wait-only process handle identifies this GUI even after PID reuse.
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return nil, err
	}
	return &launchOwner{
		exited: func() bool {
			state, err := windows.WaitForSingleObject(h, 0)
			return err == nil && state == windows.WAIT_OBJECT_0
		},
		release: func() { _ = windows.CloseHandle(h) },
	}, nil
}

// allowed lets everyone the pipe let in.
func allowed(context.Context, string) error { return nil }

func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
