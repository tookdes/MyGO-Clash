package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// Run the launchd/systemd decision on every host without opening a socket.
func TestServiceSocketOutage(t *testing.T) {
	unit := filepath.Join(t.TempDir(), "test.plist")
	missing := fmt.Errorf("dial unix: %w", os.ErrNotExist)
	check := func(err, want error) {
		t.Helper()
		_, got := checkServiceSocket(t.Context(), unit, func(context.Context) (Status, error) { return Status{}, err })
		if !errors.Is(got, want) {
			t.Fatalf("probe %v: got %v, want %v", err, got, want)
		}
	}
	check(missing, ErrNotInstalled)
	check(nil, nil)
	for _, err := range []error{context.DeadlineExceeded, context.Canceled, os.ErrPermission, &coreapi.APIError{Status: http.StatusForbidden}, &coreapi.APIError{Status: http.StatusServiceUnavailable}} {
		check(err, err)
	}
	if err := os.WriteFile(unit, nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(missing, os.ErrNotExist)
	synctest.Test(t, func(t *testing.T) {
		for _, budget := range []time.Duration{100 * time.Millisecond, 10 * time.Second} {
			ctx, cancel := context.WithTimeout(t.Context(), budget)
			start := time.Now()
			_, err := checkServiceSocket(ctx, unit, func(ctx context.Context) (Status, error) {
				<-ctx.Done()
				return Status{}, ctx.Err()
			})
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != min(budget, 2*time.Second) {
				t.Fatalf("elapsed %v, err %v", time.Since(start), err)
			}
		}
	})
}
