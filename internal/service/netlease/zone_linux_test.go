//go:build linux

package netlease

import (
	"context"
	"net"
	"testing"
	"time"
)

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
