package corehost

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/log"
	"github.com/mygo-clash/mygo-clash/internal/service/netlease"
)

// With the system and mixed stacks, firewalld may reject new connections
// from the TUN interface. Only add an unassigned link to the runtime zone.
// The persistent evidence and the service's crash recovery use the same API.
type tunTrust struct {
	dir    string
	want   atomic.Pointer[netlease.Device]
	mu     sync.Mutex
	closed bool // shutdown fences queued workers, even those with a live request context
	lease  netlease.ZoneLease
}

func (t *tunTrust) sync(ctx context.Context, name string) {
	if !isPrivileged() || ctx.Err() != nil {
		return
	}
	device, err := netlease.SnapshotDevice(name)
	if err != nil {
		log.Warnln("[TUN] firewalld: cannot confirm current TUN identity")
		return
	}
	t.schedule(ctx, device, t.set)
}

func (t *tunTrust) schedule(ctx context.Context, device netlease.Device, set func(context.Context, netlease.Device)) {
	// Coalesce repeated listener checks even if D-Bus stalls. Capture the
	// index under executorMu, not later on the worker.
	if ctx.Err() != nil || t.want.Swap(&device) != nil {
		return
	}
	go func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		want := t.want.Swap(nil)
		if !t.closed && ctx.Err() == nil {
			set(ctx, *want)
		}
	}()
}

func (t *tunTrust) release(ctx context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.closed = true
	defer t.lease.Close()
	if isPrivileged() {
		t.set(ctx, netlease.Device{})
	}
}

func (t *tunTrust) set(ctx context.Context, want netlease.Device) {
	if err := t.lease.Sync(ctx, t.dir, want); err != nil && ctx.Err() == nil {
		log.Warnln("[TUN] firewalld: cannot confirm runtime zone assignment: %v", err)
	}
}
