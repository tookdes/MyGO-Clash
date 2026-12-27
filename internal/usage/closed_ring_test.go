package usage

import (
	"strconv"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestClosedRingWrapAndReload(t *testing.T) {
	s := newStore(t)
	const n = 2*maxClosed + 7
	var first *Closed
	for i := range n {
		c := coreapi.Connection{ID: strconv.Itoa(i)}
		if i%2 == 0 {
			c.Metadata.Host = "even"
		}
		s.recordClosed(&c, Entry{}, time.Time{})
		if i == maxClosed-1 {
			first = &s.closed[0]
		}
	}
	if len(s.closed) != maxClosed || first != &s.closed[0] {
		t.Fatal("overflow allocated a new buffer or changed its length")
	}
	check := func(s *Store) {
		t.Helper()
		for _, offset := range []int{0, 6, 7, maxClosed - 1} {
			p := s.Closed(ClosedQuery{Offset: offset, Limit: 1})
			if p.Total != maxClosed || len(p.Items) != 1 || p.Items[0].ID != strconv.Itoa(n-1-offset) {
				t.Fatalf("offset %d: %+v", offset, p)
			}
		}
		p := s.Closed(ClosedQuery{Filter: "EVEN", Offset: 4, Limit: 1})
		if p.Total != maxClosed/2 || len(p.Items) != 1 || p.Items[0].ID != strconv.Itoa(n-9) {
			t.Fatalf("filtered page: %+v", p)
		}
	}
	check(s)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	check(Open(s.path))
	if err := s.ClearClosed(); err != nil {
		t.Fatal(err)
	}
	if s.closedHead != 0 || Open(s.path).Closed(ClosedQuery{}).Total != 0 {
		t.Fatal("clear retained history")
	}
	s.recordClosed(&coreapi.Connection{ID: "new"}, Entry{}, time.Time{})
	if p := s.Closed(ClosedQuery{}); len(p.Items) != 1 || p.Items[0].ID != "new" {
		t.Fatalf("reuse: %+v", p)
	}
}
