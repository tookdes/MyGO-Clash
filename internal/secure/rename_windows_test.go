package secure

import (
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows"
)

func TestRetryFileBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			err             error
			fails, attempts int
		}{
			{windows.ERROR_SHARING_VIOLATION, 4, 5},
			{windows.ERROR_ACCESS_DENIED, 2, 3},
			{windows.ERROR_ACCESS_DENIED, 10, 7},
			{windows.ERROR_DISK_FULL, 1, 1},
			{windows.ERROR_PATH_NOT_FOUND, 1, 1},
		} {
			start := time.Now()
			n := 0
			err := retryFileBusy(func() error {
				n++
				if n <= tc.fails {
					return &os.LinkError{Op: "rename", Err: tc.err}
				}
				return nil
			})
			want := tc.err
			if tc.fails < tc.attempts {
				want = nil
			}
			if n != tc.attempts || !errors.Is(err, want) || time.Since(start) > 250*time.Millisecond {
				t.Fatalf("%+v: attempts=%d err=%v elapsed=%v", tc, n, err, time.Since(start))
			}
		}
	})
}
