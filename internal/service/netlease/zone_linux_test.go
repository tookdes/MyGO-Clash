//go:build linux

package netlease

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTrustRetainsLockUntilRetirement(t *testing.T) {
	if zoneJournalPath("") != "/run/mygo-clash-standalone/firewalld.json" {
		t.Fatal("standalone cleanup bypassed")
	}
	j, api, d := zoneFixture(t)
	path := filepath.Join(filepath.Dir(j.path), "firewalld.lock")
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	z := ZoneLease{lock: lock, journal: j}
	defer z.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	other, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	attempt := func() error { return unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
	sync := func(want Device) error {
		defer z.releaseIfRetired()
		return z.journal.reconcile(t.Context(), api, want)
	}
	if err := sync(d); err != nil {
		t.Fatal(err)
	}
	api.failRead = api.reads + 1
	if err := sync(Device{}); !errors.Is(err, context.DeadlineExceeded) || !z.journal.live || !errors.Is(attempt(), unix.EWOULDBLOCK) {
		t.Fatal("failed cleanup lost ownership", err)
	}
	if err := sync(Device{}); err != nil || z.lock != nil || z.journal.live || attempt() != nil || api.removes != 1 {
		t.Fatal("confirmed cleanup did not retire lease", err)
	}
}

// A silent bus must not stall a service stop or a restarted core. This is
// an in-memory connection, not the developer's system/session D-Bus.
func TestFirewallCommandTimeout(t *testing.T) {
	raw, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := authenticateService(ctx, raw, firewallName, firewallPath); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("silent peer accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("D-Bus authentication did not honor timeout")
	}
}
