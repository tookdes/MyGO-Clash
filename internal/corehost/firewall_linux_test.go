package corehost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestTrustQueueUsesLatestDeviceAndHonorsShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var trust tunTrust
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls []string
		set := func(_ context.Context, device string) { calls = append(calls, device) }
		trust.mu.Lock()
		trust.schedule(ctx, "old", set)
		trust.schedule(ctx, "", set)
		trust.schedule(ctx, "current", set)
		trust.mu.Unlock()
		synctest.Wait()
		if len(calls) != 1 || calls[0] != "current" {
			t.Fatalf("stale or repeated command: %v", calls)
		}
		trust.mu.Lock()
		trust.schedule(ctx, "late", set)
		cancel()
		trust.mu.Unlock()
		synctest.Wait()
		if len(calls) != 1 {
			t.Fatal("trusted an interface after shutdown")
		}
	})
}

func TestTrustTimeoutCleanupAndReload(t *testing.T) {
	var trust tunTrust
	var changes, removals int
	var assigned bool
	run := func(ctx context.Context, args ...string) (string, error) {
		switch args[len(args)-1] {
		case "--state":
			return "running", nil
		case "--change-interface=tun0":
			changes++
			if changes <= 2 {
				return "", context.DeadlineExceeded
			}
			assigned = true
		case "--query-interface=tun0":
			if !assigned {
				return "no", errors.New("not assigned")
			}
			return "yes", nil
		case "--remove-interface=tun0":
			removals++
			assigned = false
		default:
			t.Fatalf("unexpected command: %v", args)
		}
		return "", nil
	}
	set := func(want string) { trust.reconcile(t.Context(), want, run) }
	set("tun0")
	if trust.iface != "" || trust.pending != "tun0" {
		t.Fatal("timeout treated as confirmed or forgotten")
	}
	set("")
	if removals != 1 || trust.pending != "" {
		t.Fatal("uncertain assignment was not cleaned up")
	}
	set("tun0")
	set("tun0")
	set("tun0")
	if changes != 3 || trust.iface != "tun0" || trust.pending != "" {
		t.Fatal("timeout did not retry, or confirmed assignment was duplicated")
	}
	assigned = false // runtime reload
	set("tun0")
	if changes != 4 || !assigned {
		t.Fatal("missing assignment after reload")
	}
}

func TestFirewallCommandTimeout(t *testing.T) {
	if os.Getenv("MYGO_TEST_FIREWALL_CHILD") == "1" {
		time.Sleep(10 * time.Second)
		return
	}
	// Only the test executable is on PATH; never invoke system firewalld.
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(dir, "firewall-cmd")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("MYGO_TEST_FIREWALL_CHILD", "1")
	start := time.Now()
	_, err = firewallCmd(context.Background(), "-test.run=^TestFirewallCommandTimeout$")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) >= 4*time.Second {
		t.Fatalf("firewall command elapsed=%v err=%v", time.Since(start), err)
	}
}
