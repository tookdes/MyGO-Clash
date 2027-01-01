package service

import (
	"net"
	"net/http"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxConnectionPinsPeer(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	f := os.NewFile(uintptr(pair[0]), "peer")
	c, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	s := &server{cfg: Config{Owner: CurrentOwner()}}
	peer := peerOf(s.bindPeer(t.Context(), c))
	owner := peer.monitor.acquire()
	_ = c.Close()
	s.peerState(c, http.StateClosed)
	if owner == nil {
		t.Fatal("connection peer not pinned")
	}
	defer owner.release()
	if peer.PID != os.Getpid() || owner.exited() {
		t.Fatal("disconnect lost live peer")
	}
}

func TestLinuxPeerExitBeforeReap(t *testing.T) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skipf("pidfd unavailable: %v", err)
	}
	_ = unix.Close(fd)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestGUIProcessLease$")
	cmd.Env = append(os.Environ(), "MYGO_TEST_GUI_STANDIN=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer in.Close()
	owner, err := trackPeer(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.release()
	if owner.exited() {
		t.Fatal("live process reported dead")
	}
	_ = in.Close()
	for {
		err = unix.Waitid(unix.P_PID, cmd.Process.Pid, new(unix.Siginfo), unix.WEXITED|unix.WNOWAIT, nil)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil || !owner.exited() {
		t.Fatalf("unreaped exit not observed: %v", err)
	}
}
