package corehost

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/mygo-clash/mygo-clash/internal/service/netlease"
)

func TestTrustQueueUsesLatestDeviceAndHonorsShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var trust tunTrust
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls []netlease.Device
		set := func(_ context.Context, device netlease.Device) { calls = append(calls, device) }
		trust.mu.Lock()
		trust.schedule(ctx, netlease.Device{Name: "tun0", Index: 4}, set)
		trust.schedule(ctx, netlease.Device{}, set)
		current := netlease.Device{Name: "tun0", Index: 5}
		trust.schedule(ctx, current, set)
		trust.mu.Unlock()
		synctest.Wait()
		if len(calls) != 1 || calls[0] != current {
			t.Fatalf("stale or repeated command: %v", calls)
		}
		trust.mu.Lock()
		trust.schedule(ctx, netlease.Device{Name: "late", Index: 6}, set)
		cancel()
		trust.mu.Unlock()
		synctest.Wait()
		if len(calls) != 1 {
			t.Fatal("trusted an interface after shutdown")
		}
	})
}
