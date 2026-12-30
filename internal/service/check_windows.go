package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// mgr.Connect and mgr.OpenService request all access. A non-elevated GUI
// only needs permission to connect and read this service's current state.
func scmState(name string) (svc.State, error) {
	label, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(manager)
	h, err := windows.OpenService(manager, label, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return 0, ErrNotInstalled
	}
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(h)
	var status windows.SERVICE_STATUS
	err = windows.QueryServiceStatus(h, &status)
	return svc.State(status.CurrentState), err
}

func checkStatus(ctx context.Context, slug string, probe statusProbe) (Status, error) {
	return waitForPipe(ctx, probe, func() (svc.State, error) {
		return scmState(Layout(slug).Label)
	}, windows.DurationSinceBoot)
}

func waitForPipe(ctx context.Context, probe statusProbe, state func() (svc.State, error), uptime func() time.Duration) (Status, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for delay := 100 * time.Millisecond; ; delay = min(delay*2, 500*time.Millisecond) {
		s, err := probe.attempt(ctx)
		var ae *coreapi.APIError
		if err == nil || errors.As(err, &ae) {
			return s, err // the pipe answered, including explicit rejection
		}
		if ctx.Err() != nil {
			return s, ctx.Err()
		}
		st, queryErr := state()
		if errors.Is(queryErr, ErrNotInstalled) {
			return s, ErrNotInstalled
		}
		if queryErr != nil {
			return s, fmt.Errorf("cannot verify service status: %w", queryErr)
		}
		// Execute reports Running before Run has bound the pipe. During
		// boot even an auto-start service can still be queued as Stopped.
		if st != svc.StartPending && st != svc.Running && !(st == svc.Stopped && uptime() < 15*time.Second) {
			return s, fmt.Errorf("service unavailable (SCM state %d): %w", st, err)
		}
		select {
		case <-ctx.Done():
			return s, fmt.Errorf("waiting for service pipe: %w", ctx.Err())
		case <-time.After(delay):
		}
	}
}
