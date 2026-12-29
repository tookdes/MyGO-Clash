package coremgr

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/service"
)

func TestSidecarStopBounded(t *testing.T) {
	denied := errors.New("kill denied")
	for _, tc := range []struct {
		name string
		err  error
	}{{"kill failed", denied}, {"wait stalled", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				killed := make(chan struct{})
				p := &sidecarProc{done: make(chan struct{}), stdin: io.NopCloser(strings.NewReader("")), kill: func() error {
					close(killed)
					return tc.err
				}}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				result := make(chan error, 1)
				go func() { result <- p.Stop(ctx) }()
				<-killed
				defer close(p.done)
				select {
				case err := <-result:
					if !errors.Is(err, context.Canceled) || (tc.err != nil && !errors.Is(err, tc.err)) || exited(p) {
						t.Fatalf("stop: %v, exited=%v", err, exited(p))
					}
				case <-time.After(2 * time.Second):
					t.Fatal("Stop blocked on Wait")
				}
			})
		})
	}
}

type stalledProcess struct {
	done chan struct{}
	stop func() error
}

func (p *stalledProcess) Done() <-chan struct{}      { return p.done }
func (p *stalledProcess) Err() error                 { return nil }
func (p *stalledProcess) PID() int                   { return 42 }
func (p *stalledProcess) Stop(context.Context) error { return p.stop() }

type fakeLaunch func() (Process, error)

func (fakeLaunch) Mode() string                                                { return "fake" }
func (f fakeLaunch) Start(context.Context, coreapi.Bootstrap) (Process, error) { return f() }
func fakeBoot(string) coreapi.Bootstrap                                        { return coreapi.Bootstrap{} }

func TestReplacementWaitsForExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stopping, release := make(chan struct{}), make(chan struct{})
		p := &stalledProcess{done: make(chan struct{}), stop: func() error {
			close(stopping)
			<-release
			return nil // even success is not an exit notification
		}}
		called := errors.New("replacement called")
		launcher := fakeLaunch(func() (Process, error) { return nil, called })
		m := &Manager{Bootstrap: fakeBoot, proc: p, launcher: launcher, wantRun: true}
		ctx := t.Context()
		defer m.Stop(ctx)
		go m.Stop(ctx)
		<-stopping
		result := make(chan error, 1)
		go func() { result <- m.Restart(ctx) }()
		close(release)
		if err := <-result; err == nil || errors.Is(err, called) {
			t.Fatalf("restart before exit: %v", err)
		}
		if s := m.State(); s.Status != StatusError || s.PID != 42 || s.Error == "" {
			t.Fatalf("missing stop failure: %+v", s)
		}
		close(p.done)
		if err := m.Restart(ctx); !errors.Is(err, called) {
			t.Fatalf("restart after exit: %v", err)
		}
	})
}

type unavailableService struct{ restored chan struct{} }

func (s unavailableService) Status(context.Context) (service.Status, error) {
	select {
	case <-s.restored:
		return service.Status{}, nil
	default:
		return service.Status{}, context.DeadlineExceeded
	}
}

func (unavailableService) StopCore(context.Context, int) error { return context.DeadlineExceeded }

func TestServiceLossIsNotExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := unavailableService{make(chan struct{})}
		p := &serviceProc{client: s, pid: 42, done: make(chan struct{})}
		go p.watch()
		time.Sleep(10 * time.Second)
		if p.Stop(t.Context()) == nil || exited(p) {
			t.Fatal("service timeout reported as exit")
		}
		time.Sleep(4 * time.Second)
		if exited(p) {
			t.Fatal("watch confirmed exit without status")
		}
		close(s.restored)
		select {
		case <-p.Done():
		case <-time.After(4 * time.Second):
			t.Fatal("watch missed late exit")
		}
	})
}

func TestFailedLaunchRetainsProcess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failed, denied := errors.New("bootstrap failed"), errors.New("kill denied")
		p := &stalledProcess{done: make(chan struct{}), stop: func() error { return denied }}
		attempts := 0
		launcher := fakeLaunch(func() (Process, error) {
			attempts++
			if attempts == 1 {
				return p, failed
			}
			return nil, failed
		})
		m := &Manager{Bootstrap: fakeBoot}
		ctx := t.Context()
		defer m.Stop(ctx)
		if err := m.Start(ctx, launcher); !errors.Is(err, failed) || !errors.Is(err, denied) {
			t.Fatalf("launch error: %v", err)
		}
		time.Sleep(time.Minute) // virtual time: cross multiple supervisor ticks
		synctest.Wait()
		if s := m.State(); attempts != 1 || s.Status != StatusError || !strings.Contains(s.Error, denied.Error()) {
			t.Fatalf("attempts=%d state=%+v", attempts, s)
		}
		close(p.done)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if attempts != 2 {
			t.Fatalf("attempts after exit: %d", attempts)
		}
	})
}
