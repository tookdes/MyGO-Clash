package usage

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func BenchmarkObserveIdle(b *testing.B) {
	for _, n := range []int{100, 1000, 5000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			s := Open(filepath.Join(b.TempDir(), "usage.json"))
			snap := coreapi.Connections{Connections: make([]coreapi.Connection, n)}
			for i := range snap.Connections {
				snap.Connections[i].ID = strconv.Itoa(i)
			}
			s.Observe(snap)
			b.ReportAllocs()
			for b.Loop() {
				s.Observe(snap)
			}
		})
	}
}
