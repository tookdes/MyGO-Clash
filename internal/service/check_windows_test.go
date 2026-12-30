package service

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestWaitForServicePipe(t *testing.T) {
	for _, tc := range []struct {
		name     string
		state    svc.State
		uptime   time.Duration
		queryErr error
		want     error
	}{
		{"starting", svc.StartPending, time.Hour, nil, nil},
		{"running before listen", svc.Running, time.Hour, nil, nil},
		{"queued", svc.Stopped, time.Second, nil, nil},
		{"stopped", svc.Stopped, time.Hour, nil, windows.ERROR_FILE_NOT_FOUND},
		{"stopping", svc.StopPending, time.Second, nil, windows.ERROR_FILE_NOT_FOUND},
		{"unknown", 0, 0, windows.ERROR_ACCESS_DENIED, windows.ERROR_ACCESS_DENIED},
		{"absent", 0, 0, ErrNotInstalled, ErrNotInstalled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := 0
				st, err := waitForPipe(t.Context(), func(context.Context) (Status, error) {
					n++
					if n <= 4 {
						return Status{}, windows.ERROR_FILE_NOT_FOUND
					}
					return Status{PID: 42}, nil
				}, func() (svc.State, error) { return tc.state, tc.queryErr }, func() time.Duration { return tc.uptime })
				if !errors.Is(err, tc.want) || (err == nil && st.PID != 42) || (err != nil && n != 1) {
					t.Fatalf("status=%+v err=%v attempts=%d", st, err, n)
				}
			})
		})
	}
}

func TestPipeDeadlineAndRejection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, timeout := range []time.Duration{time.Second, 10 * time.Second} {
			limit := min(timeout, 5*time.Second)
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			_, err := waitForPipe(ctx, func(context.Context) (Status, error) { return Status{}, windows.ERROR_FILE_NOT_FOUND }, func() (svc.State, error) { return svc.StartPending, nil }, nil)
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != limit {
				t.Fatalf("elapsed=%v err=%v", time.Since(start), err)
			}
		}
		denied := &coreapi.APIError{Status: http.StatusForbidden}
		_, err := waitForPipe(t.Context(), func(context.Context) (Status, error) { return Status{}, denied }, nil, nil)
		if err != denied {
			t.Fatal(err)
		}
	})
}
