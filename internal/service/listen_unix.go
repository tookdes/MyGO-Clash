//go:build !windows

package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// coreSDDL is the security descriptor of the core's pipe (Windows only).
const coreSDDL = ""

// Accept only canonical decimal UIDs, excluding the uid_t -1 sentinel.
func validOwner(owner string) bool {
	n, err := strconv.ParseUint(owner, 10, 32)
	return err == nil && n < 1<<32-1 && strconv.Itoa(int(n)) == owner
}

// listen listens on the service's socket. Everyone may connect; authorize
// lets only the owner and root through.
func listen(path, owner string) (net.Listener, error) {
	if !validOwner(owner) {
		return nil, fmt.Errorf("invalid owner %q", owner)
	}
	_ = os.Remove(path) // root's own path, in a directory only root writes
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// connContext records the user on the other side of the connection.
func connContext(ctx context.Context, c net.Conn) context.Context {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return ctx
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return ctx
	}
	peer := Peer{}
	_ = raw.Control(func(fd uintptr) {
		if uid, pid, err := peerCredentials(int(fd)); err == nil {
			peer = Peer{UID: uid, PID: pid, Known: true}
		}
	})
	return context.WithValue(ctx, peerKey{}, peer)
}

func allowed(ctx context.Context, owner string) error {
	p := peerOf(ctx)
	if !p.Known {
		return errors.New("the service cannot tell who is connecting")
	}
	if p.UID == 0 || (p.UID >= 0 && strconv.Itoa(p.UID) == owner) {
		return nil
	}
	return fmt.Errorf("user %d may not use this service, which belongs to user %s", p.UID, owner)
}

func trackPeer(pid int) (*launchOwner, error) {
	p, err := os.FindProcess(pid)
	if err != nil {
		return nil, err
	}
	// Linux uses pidfds when available. With only a PID, reuse can delay
	// cleanup but never authorizes it: only a definite absence counts.
	return &launchOwner{
		exited: func() bool {
			err := p.Signal(syscall.Signal(0))
			return errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH)
		},
		release: func() { _ = p.Release() },
	}, nil
}

func hideWindow(*exec.Cmd) {}
