package service

import (
	"net"

	"golang.org/x/sys/unix"
)

func trackConnection(c net.Conn, pid int) (*launchOwner, error) {
	// Linux 6.5+ can pin the actual connecting task, even if the socket
	// spent time in the accept queue and its numeric PID has been reused.
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil, unix.EINVAL
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return nil, err
	}
	var fd int
	var sockErr error
	if err := raw.Control(func(s uintptr) {
		fd, sockErr = unix.GetsockoptInt(int(s), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	}); err != nil {
		return nil, err
	}
	switch sockErr {
	case nil:
		return watchPidfd(fd), nil
	case unix.ENOPROTOOPT, unix.EINVAL, unix.ENOSYS, unix.EPERM, unix.EACCES:
		return trackPeer(pid)
	default:
		return nil, sockErr
	}
}

func trackPeer(pid int) (*launchOwner, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if err == nil {
		return watchPidfd(fd), nil
	}
	if err != unix.ENOSYS && err != unix.EPERM && err != unix.EACCES {
		return nil, err
	}
	// On older or sandboxed kernels, reuse may delay cleanup. Only a
	// definite absence (never permission failure) authorizes takeover.
	return &launchOwner{
		exited:  func() bool { return unix.Kill(pid, 0) == unix.ESRCH },
		release: func() {},
	}, nil
}

func watchPidfd(fd int) *launchOwner {
	return &launchOwner{
		exited: func() bool {
			// POLLIN marks exit before wait/reaping, unlike signal 0.
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			n, err := unix.Poll(fds, 0)
			return err == nil && n == 1 && fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0
		},
		release: func() { _ = unix.Close(fd) },
	}
}
