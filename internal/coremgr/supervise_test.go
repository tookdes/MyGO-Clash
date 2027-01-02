package coremgr

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/service"
)

func TestSupervisorSwitchAndCrashBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		advance := func(d time.Duration) { time.Sleep(d); synctest.Wait() }
		c := coreapi.New("")
		c.Close() // deterministic health failure, no IPC
		p := &stalledProcess{done: make(chan struct{})}
		p.stop = func() error { close(p.done); return nil }
		ctx, cancel := context.WithCancel(t.Context())
		starts := 0
		m := &Manager{Bootstrap: fakeBoot, proc: p, client: c, wantRun: true, cancel: cancel, restarts: 8,
			state: State{Status: StatusRunning, StartedAt: time.Now().Add(-time.Hour)},
			launcher: fakeLaunch(func() (Process, error) {
				starts++
				return nil, errors.New("unexpected replacement")
			})}
		defer m.Stop(t.Context())
		go m.supervise(ctx, 0)
		advance(21 * time.Second)
		if !m.BeginSwitch(c) {
			t.Fatal("switch rejected")
		}
		advance(time.Minute)
		if exited(p) || !m.Configured(c, nil) {
			t.Fatal("killed during a live apply")
		}
		advance(20 * time.Second)
		if exited(p) {
			t.Fatal("counted failures across readiness epochs")
		}
		advance(10 * time.Second)
		if !exited(p) || m.State().Restarts != 9 {
			t.Fatal("missed genuine outage or reset backoff on age alone", m.State())
		}
		advance(2 * time.Minute)
		m.Stop(t.Context())
		advance(10 * time.Minute)
		if starts != 0 {
			t.Fatal("rapid restart or manual stop ignored")
		}
	})
}

func TestSupervisorCleanupBacksOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := coreapi.New("")
		c.Close()
		stops := 0
		p := &stalledProcess{done: make(chan struct{}), stop: func() error {
			stops++
			return context.DeadlineExceeded
		}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		m := &Manager{proc: p, client: c, wantRun: true, cancel: cancel}
		go m.supervise(ctx, 0)
		time.Sleep(30 * time.Minute)
		synctest.Wait()
		if stops < 3 || stops > 15 || m.Control() != nil || m.proc != p {
			t.Fatalf("unbounded cleanup or lost process guard: stops=%d", stops)
		}
		cancel()
		synctest.Wait()
		close(p.done)
		m.Stop(t.Context())
	})
}

func TestSupervisorServiceOwnership(t *testing.T) {
	for _, scenario := range []string{"same PID replacement", "external stop", "service changed", "crash"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := new(nonceService)
				proc, err := (ServiceLauncher{Client: s}).Start(t.Context(), coreapi.Bootstrap{})
				if err != nil {
					t.Fatal(err)
				}
				p := proc.(*serviceProc)
				defer p.finish(nil)
				c := coreapi.New("")
				c.Close() // never use real IPC, even on a supervisor regression
				if err := p.bindControl(t.Context(), c); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				m := &Manager{Bootstrap: fakeBoot, proc: p, client: c, wantRun: true, cancel: cancel, launcher: ServiceLauncher{Client: s}}
				defer m.Stop(t.Context())
				m.Configured(c, nil)
				checks, _ := m.Checks()
				go m.supervise(ctx, 0)
				synctest.Wait()
				s.mu.Lock()
				switch scenario {
				case "same PID replacement":
					s.status.CoreID = "foreign"
				case "external stop", "crash":
					s.status.CoreRunning, s.status.CorePID, s.status.CoreID = false, 0, ""
					if scenario == "crash" {
						s.status.CoreError = "unexpected exit"
					}
				case "service changed":
					s.status.PID++
				}
				s.mu.Unlock()
				time.Sleep(4 * time.Second) // before the first health RPC
				synctest.Wait()
				if m.Control() != nil || m.Client() != nil || checks.Err() == nil || m.Configured(c, nil) {
					t.Fatal("access survived loss of ownership")
				}
				if scenario == "crash" {
					if s.starts != 2 || s.stops != 0 {
						t.Fatalf("owned crash recovery changed: starts=%d stops=%d", s.starts, s.stops)
					}
					return
				}
				s.report(service.Status{}, nil)
				time.Sleep(10 * time.Minute)
				synctest.Wait()
				if s.starts != 1 || s.stops != 0 || !exited(p) {
					t.Fatalf("took over replacement or undid external stop: starts=%d stops=%d", s.starts, s.stops)
				}
			})
		})
	}
}
