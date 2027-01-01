package service

import "golang.org/x/sys/unix"

func trackPeer(pid int) (*launchOwner, error) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return nil, err
	}
	start := info.Proc.P_starttime
	if int(info.Proc.P_pid) != pid || start.Sec <= 0 {
		return nil, unix.EIO
	}
	return &launchOwner{
		exited: func() bool {
			current, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
			if err != nil {
				// x/sys reports EIO for an empty result as well as a short
				// read. Confirm absence independently before reclaiming.
				return unix.Kill(pid, 0) == unix.ESRCH
			}
			return darwinPeerExited(pid, start, current.Proc)
		},
		release: func() {},
	}, nil
}

func darwinPeerExited(pid int, start unix.Timeval, current unix.ExternProc) bool {
	const zombie = 5 // SZOMB, sys/proc.h
	return int(current.P_pid) == pid && (current.P_stat == zombie ||
		(current.P_starttime.Sec > 0 && current.P_starttime != start))
}
