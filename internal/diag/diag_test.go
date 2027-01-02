package diag

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestTimelineEvictionAndIsolation(t *testing.T) {
	var timeline Timeline
	for i := range Capacity + 9 {
		timeline.Record(ApplyConflict, Detail{Attempt: i, Port: 7897}, fmt.Errorf("private: %w", syscall.EADDRINUSE))
	}
	s := timeline.Snapshot()
	if len(s) != Capacity || s[0].Attempt != 9 || s[Capacity-1].Attempt != Capacity+8 {
		t.Fatal("incorrect eviction order")
	}
	s[0].Errno = "private"
	b, err := json.Marshal(timeline.Snapshot())
	if err != nil || strings.Contains(string(b), "private") || !strings.Contains(string(b), "APPLY_PORT_CONFLICT") || !strings.Contains(string(b), "EADDRINUSE") {
		t.Fatal("lost classification, retained arbitrary text or shared storage", err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				timeline.Record(Code(255), Detail{}, nil)
				if len(timeline.Snapshot()) != Capacity {
					t.Error("unexpected size")
					return
				}
			}
		})
	}
	wg.Wait()
	if b, err := json.Marshal(timeline.Snapshot()); err != nil || !strings.Contains(string(b), "UNKNOWN") {
		t.Fatal("unexpected code output", err)
	}
}
