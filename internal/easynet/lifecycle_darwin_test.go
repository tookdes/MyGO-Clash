package easynet

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// The Darwin supervisor re-execs the current binary, here the test binary.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "easytier-guard" {
		if err := Guard(os.Args[2:]); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == "-c" && filepath.Base(os.Args[0]) == "easytier-core" {
		ln, err := net.Listen("tcp4", os.Args[4])
		if err != nil {
			os.Exit(1)
		}
		defer ln.Close()
		for {
			c, err := ln.Accept()
			if err != nil {
				os.Exit(1)
			}
			c.Close()
		}
	}
	os.Exit(m.Run())
}

func TestExternalHostCrashReleasesRPC(t *testing.T) {
	if home := os.Getenv("MYGO_TEST_ET_CRASH_HOME"); home != "" {
		e := fixtureExternal(home)
		if err := e.Configure(&coreapi.EasyTierConfig{Enabled: true, External: true, ConfigTOML: "hostname='lab'", RPCPortal: os.Getenv("MYGO_TEST_ET_CRASH_PORT")}); err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		time.Sleep(30 * time.Second)
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	e, cfg := fakeExternal(t, "exit 1", "exit 1")
	path := filepath.Join(e.home, "bin", "easytier-core")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(self, path); err != nil {
		t.Fatal(err)
	}
	host := exec.Command(self, "-test.run=^TestExternalHostCrashReleasesRPC$")
	host.Env = append(os.Environ(), "MYGO_TEST_ET_CRASH_HOME="+e.home, "MYGO_TEST_ET_CRASH_PORT="+cfg.RPCPortal)
	if err := host.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = host.Process.Kill(); _ = host.Wait() }()
	awaitExternal(t, e, func() bool {
		conn, err := net.DialTimeout("tcp4", cfg.RPCPortal, 100*time.Millisecond)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
	if err := host.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	awaitExternal(t, e, func() bool {
		ln, err := net.Listen("tcp4", cfg.RPCPortal)
		if err != nil {
			return false
		}
		ln.Close()
		return true
	})
}

func fixtureExternal(home string) *External {
	e := NewExternal(home)
	e.resolveBinaries = func(context.Context) (string, string, error) {
		return filepath.Join(home, "bin", "easytier-core"), filepath.Join(home, "bin", "easytier-cli"), nil
	}
	return e
}

func fakeExternal(t *testing.T, core, cli string) (*External, *coreapi.EasyTierConfig) {
	t.Helper()
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{"core": core, "cli": cli} {
		if err := os.WriteFile(filepath.Join(bin, "easytier-"+name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	e := fixtureExternal(home)
	t.Cleanup(e.Close)
	return e, &coreapi.EasyTierConfig{Enabled: true, External: true, RPCPortal: addr, ConfigTOML: "hostname = 'lab'\n"}
}

func awaitExternal(t *testing.T, e *External, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %+v", e.Status())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestExternalCleanExitRetries(t *testing.T) {
	e, cfg := fakeExternal(t, "exit 0", "exit 1")
	if err := e.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	awaitExternal(t, e, func() bool { return e.Status().BackendState == "Retrying" })
	if !strings.Contains(e.Status().Error, "normally") {
		t.Fatalf("clean exit: %+v", e.Status())
	}
	if _, err := os.Stat(filepath.Join(e.home, runtimeConfig)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("runtime config retained after exit")
	}
}

func TestExternalPortConflictDoesNotPoll(t *testing.T) {
	e, cfg := fakeExternal(t, "exit 1", `touch "$(dirname "$0")/queried"`)
	ln, err := net.Listen("tcp4", cfg.RPCPortal)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := e.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	awaitExternal(t, e, func() bool { return e.Status().BackendState == "Retrying" })
	if !strings.Contains(e.Status().Error, cfg.RPCPortal) {
		t.Fatalf("no port conflict: %+v", e.Status())
	}
	if _, err := os.Stat(filepath.Join(e.home, "bin", "queried")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("queried someone else's RPC server")
	}
}

func TestExternalFailedPeerStillUsesRoutes(t *testing.T) {
	e, cfg := fakeExternal(t, `exit 1`, `
case "$7" in
node) echo '{"hostname":"lab","ipv4_addr":"10.0.0.1/24"}';;
peer) exit 1;;
route) echo '[{"ipv4":"10.0.0.2/24","path_len":1,"next_hop_ipv4":"DIRECT"}]';;
esac`)
	st, err := readCLIStatus(t.Context(), filepath.Join(e.home, "bin", "easytier-cli"), cfg.RPCPortal, "test")
	if err != nil || !strings.Contains(st.Error, "peer") || len(st.Peers) != 1 || !st.Peers[0].Direct {
		t.Fatalf("route lost when peer query failed: %+v, %v", st, err)
	}
}

func TestExternalReplaceRunningInstance(t *testing.T) {
	e, cfg := fakeExternal(t, `exec /bin/sleep 30`, `
case "$7" in
node) echo "{\"hostname\":\"$4\",\"ipv4_addr\":\"10.0.0.1/24\"}";;
*) echo '[]';;
esac`)
	start := func() string {
		if err := e.Configure(cfg); err != nil {
			t.Fatal(err)
		}
		awaitExternal(t, e, func() bool { return e.Status().BackendState == "Running" })
		if _, err := os.Stat(filepath.Join(e.home, runtimeConfig)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("runtime config retained after successful startup")
		}
		return e.Status().Hostname
	}
	first := start()
	if first == "" || first != start() {
		t.Fatal("unchanged configuration restarted the process")
	}
	cfg.ConfigTOML = "hostname = 'changed'\n"
	if first == start() {
		t.Fatal("new generation reused the old instance")
	}
}

func TestExternalCloseJoinsPendingCLI(t *testing.T) {
	e, cfg := fakeExternal(t, `exec /bin/sleep 30`, `
[ "$3" = -n ] && [ -n "$4" ] || exit 1
case "$7" in
node) echo '{"hostname":"old","ipv4_addr":"10.0.0.1/24"}';;
peer) /bin/sleep 0.25 & touch "$(dirname "$0")/entered"; wait; echo '[]';;
route) echo '[]';;
esac`)
	if err := e.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	awaitExternal(t, e, func() bool {
		_, err := os.Stat(filepath.Join(e.home, "bin", "entered"))
		return err == nil
	})
	if err := e.Configure(nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond)
	if st := e.Status(); st.BackendState != "Stopped" || st.Hostname != "" {
		t.Fatalf("old poll overwrote shutdown: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(e.home, runtimeConfig)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("plaintext left behind after shutdown")
	}
}
