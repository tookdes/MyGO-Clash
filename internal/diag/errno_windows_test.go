package diag

import (
	"fmt"
	"os"
	"syscall"
	"testing"
)

func TestWrappedNativeErrno(t *testing.T) {
	for code, want := range map[syscall.Errno]string{10048: "EADDRINUSE", 10061: "ECONNREFUSED", 10060: "ETIMEDOUT", 32: "EBUSY", 33: "EBUSY", 99999: ""} {
		var timeline Timeline
		err := &os.PathError{Op: "open", Path: "private", Err: code}
		timeline.Record(StatsProtected, Detail{}, fmt.Errorf("not for export: %w", err))
		if got := timeline.Snapshot()[0].Errno; got != want {
			t.Errorf("native %d: got %q want %q", code, got, want)
		}
	}
}
