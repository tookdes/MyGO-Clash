package app

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/usage"
)

func TestStatsPollingPausesWhileHiddenAndResumesOnShow(t *testing.T) {
	m := &mainUI{a: newDashTestApp(t), page: "stats", st: config.Defaults()}
	m.stats.started = true // skip async Devices lookup

	var calls atomic.Int32
	done := make(chan int32, 16)
	m.stats.queryFn = func(_ context.Context, q usage.StatsQuery) (usage.StatsReport, error) {
		n := calls.Add(1)
		done <- n
		return usage.StatsReport{From: "2026-12-29", To: "2026-12-29", Up: int64(n * 100), Down: 1}, nil
	}

	tt := dialogTester(m, m.statsView)
	defer tt.Close()

	waitCall := func(want int32) {
		t.Helper()
		select {
		case got := <-done:
			if got != want {
				t.Fatalf("got query #%d, want #%d", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for query #%d (have %d)", want, calls.Load())
		}
		// Pump frames so postUI callback runs and clears s.loading.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			tt.Frame()
			if r := m.stats.report.Peek(); r != nil && r.Up == int64(want*100) && !m.stats.loading {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("report did not update for query #%d (loading=%v, report=%+v)", want, m.stats.loading, m.stats.report.Peek())
	}

	// Initial mount triggers query #1.
	waitCall(1)

	// Visible 10s tick triggers query #2.
	tt.Advance(10 * time.Second)
	waitCall(2)

	// Hide window: advancing 30s must trigger zero background queries.
	tt.SetWindowHidden(true)
	tt.Frame()
	tt.Advance(30 * time.Second)
	tt.Frame()
	if got := calls.Load(); got != 2 {
		t.Fatalf("hidden window polled Stats %d times (want 2)", got)
	}

	// Show window: must immediately load a fresh report (#3).
	tt.SetWindowHidden(false)
	tt.Frame()
	waitCall(3)

	// Visible 10s tick resumes (#4).
	tt.Advance(10 * time.Second)
	waitCall(4)
}

func TestStatsCoalescesTicksAndDiscardsStaleResponses(t *testing.T) {
	m := &mainUI{a: newDashTestApp(t), page: "stats", st: config.Defaults()}
	m.stats.started = true

	var mu sync.Mutex
	var calls int
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondDone := make(chan struct{})

	m.stats.queryFn = func(_ context.Context, q usage.StatsQuery) (usage.StatsReport, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()

		if n == 1 {
			close(firstStarted)
			<-releaseFirst
			return usage.StatsReport{From: "2026-12-29", To: "2026-12-29", Up: 111, Down: 1}, nil
		}
		defer func() {
			if n == 2 {
				close(secondDone)
			}
		}()
		return usage.StatsReport{From: "2026-12-29", To: "2026-12-29", Up: 222, Down: 1}, nil
	}

	tt := dialogTester(m, m.statsView)
	defer tt.Close()

	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial query")
	}

	// While query #1 is still in flight, a 10s periodic tick must coalesce (no extra query).
	tt.Advance(10 * time.Second)
	tt.Frame()
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("expected overlapping 10s tick to coalesce while loading, got %d calls", gotCalls)
	}

	// User changes filter -> immediately fires query #2 with a newer request counter.
	m.stats.where[usage.DimApp] = "chrome"
	m.stats.bumpWhere()
	tt.Frame()

	select {
	case <-secondDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for newer filter query")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if r := m.stats.report.Peek(); r != nil && r.Up == 222 && !m.stats.loading {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if r := m.stats.report.Peek(); r == nil || r.Up != 222 {
		t.Fatalf("newer filter report not applied: %+v", r)
	}

	// Now let stale query #1 finish out of order; it must be discarded.
	close(releaseFirst)
	for range 5 {
		time.Sleep(10 * time.Millisecond)
		tt.Frame()
	}
	if r := m.stats.report.Peek(); r == nil || r.Up != 222 {
		t.Fatalf("stale out-of-order response overwrote newer report: %+v", r)
	}
}
