package corehost

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestStopCancelsGeoAndRejectsCommit(t *testing.T) {
	h := new(host)
	h.life, h.shutdown = context.WithCancel(t.Context())
	defer h.shutdown()
	req, cancel := context.WithCancel(t.Context())
	ctx, finish := h.operation(req)
	defer finish()
	cancel()
	unexpected := func() { t.Fatal("committed canceled configuration") }
	if err := h.commitListeners(ctx, unexpected); !errors.Is(err, context.Canceled) {
		t.Fatalf("request canceled: %v", err)
	}

	active, done := h.operation(t.Context())
	defer done()
	h.shutdown()
	if err := h.commitListeners(t.Context(), unexpected); !errors.Is(err, context.Canceled) {
		t.Fatalf("host stopped: %v", err)
	}
	select {
	case <-active.Done():
	case <-time.After(time.Second):
		t.Fatal("in-flight download not canceled")
	}
	queued, release := h.operation(t.Context())
	defer release()
	if queued.Err() == nil {
		t.Fatal("queued job admitted after stop")
	}
	if err := h.geo.update(queued); !errors.Is(err, context.Canceled) || !h.geo.next.IsZero() {
		t.Fatalf("canceled update: err=%v next=%v", err, h.geo.next)
	}
}

func TestAutoGeoStopsWhileApplyBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := new(host)
		h.geo.plan.interval = time.Hour
		h.applyMu.Lock()
		defer h.applyMu.Unlock()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.autoGeo(ctx)
		}()
		time.Sleep(61 * time.Second)
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("automatic update waited for applyMu on stop")
		}
	})
}

func TestShutdownBypassesBusyApplyMu(t *testing.T) {
	h := new(host)
	h.applyMu.Lock()
	stopped := make(chan struct{})
	done := make(chan struct{})
	go func() {
		h.cleanup(func() { close(stopped) }, func() {})
		close(done)
	}()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Error("shutdown waited for configuration preparation")
	}
	h.applyMu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cleanup did not drain")
	}
}

func TestShutdownExcludesCommitAndBoundsDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &host{life: t.Context()}
		if err := h.commitListeners(t.Context(), func() {
			if h.executorMu.TryLock() {
				h.executorMu.Unlock()
				t.Error("commit not serialized")
			}
		}); err != nil {
			t.Fatal(err)
		}
		blocked := make(chan struct{})
		defer close(blocked)
		start := time.Now()
		h.cleanup(func() {
			if h.executorMu.TryLock() {
				h.executorMu.Unlock()
				t.Error("shutdown not serialized")
			}
		}, func() { <-blocked })
		if elapsed := time.Since(start); elapsed <= 0 || elapsed >= 5*time.Second {
			t.Fatalf("cleanup elapsed %v", elapsed)
		}
	})
}
