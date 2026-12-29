package usage

import (
	"os"
	"strconv"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestDelayedCoreTotals(t *testing.T) {
	s := newStore(t)
	s.SetOptions(Options{Keep: 90, Exclude: func(c *coreapi.Connection) bool { return c.ID == "ignored" }})
	s.Observe(snap(300, 400))
	a := conn("a", "a.com", "p", 10, 20)
	b := conn("ignored", "b.com", "p", 1, 3)
	s.Observe(snap(300, 405, a, b))
	s.Observe(snap(311, 423, a, b)) // counters caught up, no new bytes
	if r := s.Query(StatsQuery{Range: "today"}); r.Up != 10 || r.Down != 20 || r.Conns != 1 {
		t.Fatalf("late totals counted twice: %d/%d/%d", r.Up, r.Down, r.Conns)
	}
	s.Observe(snap(321, 430)) // real short-lived traffic
	if r := s.Query(StatsQuery{Range: "today"}); r.Up != 20 || r.Down != 27 {
		t.Fatalf("short traffic lost: %d/%d", r.Up, r.Down)
	}
	s.Observe(snap(321, 430, conn("c", "a.com", "p", 12, 14)))
	s.Observe(snap(5, 6)) // core restarted; do not spend old credit
	if r := s.Query(StatsQuery{Range: "today"}); r.Up != 37 || r.Down != 47 {
		t.Fatalf("restart: %d/%d", r.Up, r.Down)
	}
}

func TestObserveIdleAndBurstRelease(t *testing.T) {
	s := newStore(t)
	frame := snap(0, 0)
	for i := range 2048 {
		frame.Connections = append(frame.Connections, conn(strconv.Itoa(i), "a.com", "p", 1, 2))
	}
	s.Observe(frame)
	if n := testing.AllocsPerRun(10, func() { s.Observe(frame) }); n > 1 {
		t.Fatalf("idle allocations: %.1f", n)
	}
	s.Observe(snap(0, 0, frame.Connections[1]))
	s.Observe(snap(0, 0, frame.Connections[1]))
	if s.peakOpen != 1 || len(s.open) != 1 {
		t.Fatal("burst capacity retained")
	}
	if page := s.Closed(ClosedQuery{}); page.Total != 2047 || page.Items[0].Down != 2 {
		t.Fatal("lost or duplicated closed connections", page.Total)
	}
}

func TestRetryFailedHistoryFlush(t *testing.T) {
	s := newStore(t)
	s.Observe(snap(0, 0))
	s.Observe(snap(10, 20, conn("a", "a.com", "p", 10, 20)))
	s.Observe(snap(10, 20))
	paths := []string{s.path, s.closedPath(), s.flowPath(noon.Format(dateFormat))}
	for _, p := range paths {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Flush(); err == nil {
		t.Fatal("ignored write failure")
	}
	for _, p := range paths {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		if b, err := os.ReadFile(p); err != nil || len(b) == 0 {
			t.Fatal(p, err)
		}
	}
}
