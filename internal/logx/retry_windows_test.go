package logx

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestRetryLogBusy(t *testing.T) {
	calls := 0
	err := retryLogOp(func() error {
		calls++
		if calls == 1 {
			return &os.LinkError{Err: windows.ERROR_SHARING_VIOLATION}
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}
