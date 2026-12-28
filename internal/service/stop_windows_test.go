package service

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

type mockInstalledService struct {
	initial, current             svc.State
	stopErr, queryErr, deleteErr error
	deleted                      bool
}

func (s *mockInstalledService) Control(cmd svc.Cmd) (svc.Status, error) {
	if cmd != svc.Stop {
		panic("unexpected control")
	}
	return svc.Status{State: s.initial}, s.stopErr
}

func (s *mockInstalledService) Query() (svc.Status, error) {
	return svc.Status{State: s.current}, s.queryErr
}

func (s *mockInstalledService) Delete() error {
	s.deleted = true
	return s.deleteErr
}

func TestStopAndDeleteRequiresStopped(t *testing.T) {
	failure := errors.New("SCM failure")
	for _, tc := range []struct {
		name         string
		s            mockInstalledService
		delete, fail bool
	}{
		{"stopped", mockInstalledService{initial: svc.Stopped}, true, false},
		{"pending", mockInstalledService{initial: svc.StopPending, current: svc.Stopped}, true, false},
		{"already stopped", mockInstalledService{stopErr: failure, current: svc.Stopped}, true, false},
		{"stop refused", mockInstalledService{stopErr: failure, current: svc.Running}, false, true},
		{"query failed", mockInstalledService{initial: svc.StopPending, queryErr: failure}, false, true},
		{"timeout", mockInstalledService{initial: svc.StopPending, current: svc.StopPending}, false, true},
		{"delete failed", mockInstalledService{initial: svc.Stopped, deleteErr: failure}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var elapsed time.Duration
			err := stopAndDelete(&tc.s, func(d time.Duration) {
				elapsed += d
				if elapsed > 12*time.Second {
					t.Fatal("unbounded wait")
				}
			})
			if (err != nil) != tc.fail || tc.s.deleted != tc.delete {
				t.Fatalf("deleted=%t err=%v", tc.s.deleted, err)
			}
		})
	}
}
