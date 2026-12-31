//go:build windows

package coreapi

import (
	"context"
	"net"
	"strings"

	"github.com/metacubex/wireguard-go/ipc/namedpipe"
	"golang.org/x/sys/windows"
)

// Dial connects to a core's named pipe, or to a Unix socket path.
func Dial(ctx context.Context, addr string) (net.Conn, error) {
	if strings.HasPrefix(strings.ToLower(addr), `\\.\pipe\`) {
		if systemPipe(addr) {
			sid, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
			if err != nil {
				return nil, err
			}
			return (&namedpipe.DialConfig{ExpectedOwner: sid}).DialContext(ctx, addr)
		}
		conn, err := namedpipe.DialContext(ctx, addr)
		if err != nil {
			return nil, err
		}
		if err := checkSidecar(conn); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", addr)
}

func systemPipe(addr string) bool {
	name := strings.ToLower(addr)
	return strings.HasSuffix(name, "-service") || strings.HasSuffix(name, "-service-core")
}

// Mihomo leaves the owner to the token default (possibly Administrators
// when elevated). Check the actual server user too: ownership alone does
// not identify an individual instance of a multi-instance pipe.
func checkSidecar(conn net.Conn) error {
	pipe, ok := conn.(interface{ Handle() windows.Handle })
	if !ok {
		return windows.ERROR_ACCESS_DENIED
	}
	h := pipe.Handle()
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || (!owner.Equals(me.User.Sid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return windows.ERROR_ACCESS_DENIED
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		return err
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(proc)
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	if !user.User.Sid.Equals(me.User.Sid) {
		return windows.ERROR_ACCESS_DENIED
	}
	return nil
}
