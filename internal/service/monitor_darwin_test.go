package service

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinPeerIdentity(t *testing.T) {
	start := unix.Timeval{Sec: 123, Usec: 4}
	p := unix.ExternProc{P_pid: 42, P_starttime: start, P_stat: 2}
	if darwinPeerExited(42, start, p) {
		t.Fatal("live owner reported dead")
	}
	p.P_starttime.Usec++
	if !darwinPeerExited(42, start, p) {
		t.Fatal("PID reuse missed")
	}
	p.P_starttime = unix.Timeval{}
	if darwinPeerExited(42, start, p) {
		t.Fatal("missing timestamp interpreted as exit")
	}
	p.P_starttime, p.P_stat = start, 5
	if !darwinPeerExited(42, start, p) {
		t.Fatal("zombie retained ownership")
	}
}
