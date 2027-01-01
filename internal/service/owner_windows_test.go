package service

import (
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/metacubex/wireguard-go/ipc/namedpipe"
	"golang.org/x/sys/windows"
)

// Verify the real pipe implementation exposes the *client* PID to the
// helper. Use a disposable user-only pipe, not the installed service.
func TestLaunchOwnerPipe(t *testing.T) {
	const child = "MYGO_TEST_PIPE_PEER"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if addr := os.Getenv(child); addr != "" {
		c, err := namedpipe.DialContext(ctx, addr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	addr := `\\.\pipe\mygo-test-peer-` + rand.Text()
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;GWGR;;;" + CurrentOwner() + ")")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&namedpipe.ListenConfig{SecurityDescriptor: sd}).Listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLaunchOwnerPipe$")
	hideWindow(cmd)
	cmd.Env = append(os.Environ(), child+"="+addr)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	s := new(server)
	peer := peerOf(s.bindPeer(ctx, c))
	owner := peer.monitor.acquire()
	_ = c.Close()
	s.peerState(c, http.StateClosed)
	if owner == nil {
		t.Fatal("pipe peer not pinned at connection time")
	}
	defer owner.release()
	if peer.PID != cmd.Process.Pid {
		t.Fatalf("peer PID %d, want client %d", peer.PID, cmd.Process.Pid)
	}
	if owner.exited() {
		t.Fatal("RPC disconnect was treated as GUI exit")
	}
	_ = in.Close()
	if err := cmd.Wait(); err != nil || !owner.exited() {
		t.Fatalf("GUI exit not observed: %v", err)
	}
}

func TestServiceSID(t *testing.T) {
	for _, owner := range []string{CurrentOwner(), "S-1-5-18"} {
		if !validOwner(owner) {
			t.Errorf("rejected %q", owner)
		}
	}
	for _, owner := range []string{"", "SY", "S-1-5-018", "S-1-5-4294967296", "S-1-5-18)"} {
		if validOwner(owner) {
			t.Errorf("accepted %q", owner)
		}
	}
	sd, err := windows.SecurityDescriptorFromString(coreSDDL)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsWellKnown(windows.WinLocalSystemSid) {
		t.Fatalf("core owner: %v %v", owner, err)
	}
}

func TestServiceKnownFolders(t *testing.T) {
	want, err := windowsLayout("muse-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("ProgramData", t.TempDir())
	if got := Layout("muse-test"); got != want {
		t.Fatalf("layout changed: %+v", got)
	}
}
