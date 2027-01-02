package coremgr

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestWrongEndpointCleansOwnedSidecar(t *testing.T) {
	for _, scenario := range []string{"retry", "manual restart", "failed restart", "late exit"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var killCount, startCount atomic.Int32
				p := &sidecarProc{pid: 42, done: make(chan struct{}), stdin: io.NopCloser(strings.NewReader(""))}
				p.kill = func() error {
					kills := killCount.Add(1)
					if kills == 1 || (scenario == "failed restart" && kills == 2) {
						return errors.New("kill denied")
					}
					close(p.done)
					return nil
				}
				called := errors.New("replacement attempted")
				c := coreapi.New("")
				c.Close()
				m := &Manager{Bootstrap: fakeBoot, proc: p, client: c, wantRun: true, cancel: cancel,
					state: State{PID: 42, StartedAt: time.Now()}, launcher: fakeLaunch(func() (Process, error) {
						startCount.Add(1)
						return nil, called
					})}
				defer m.Stop(t.Context())
				m.Configured(c, nil)
				checks, _ := m.Checks()
				go m.superviseWithHealth(ctx, 0, func(*coreapi.Client, context.Context) (coreapi.Health, error) {
					if scenario == "retry" {
						return coreapi.Health{PID: 42, StartedAt: time.Now()}, nil
					}
					return coreapi.Health{PID: 99}, nil
				})
				time.Sleep(18 * time.Second)
				synctest.Wait()
				kills, starts := killCount.Load(), startCount.Load()
				if kills != 1 || starts != 0 || m.proc != p || m.stopErr == nil || m.Control() != nil || checks.Err() == nil {
					t.Fatalf("lost guard or exposed foreign endpoint: kills=%d starts=%d state=%+v", kills, starts, m.State())
				}
				wantKills := int32(2)
				switch scenario {
				case "manual restart":
					if err := m.Restart(t.Context()); !errors.Is(err, called) {
						t.Fatal(err)
					}
				case "failed restart":
					if err := m.Restart(t.Context()); err == nil || errors.Is(err, called) || startCount.Load() != 0 {
						t.Fatalf("restarted before exit: %v", err)
					}
					wantKills = 3
					time.Sleep(12 * time.Second)
				case "late exit":
					close(p.done)
					wantKills = 1
					time.Sleep(2 * time.Second)
				default:
					time.Sleep(16 * time.Second)
				}
				synctest.Wait()
				kills, starts = killCount.Load(), startCount.Load()
				if !exited(p) || kills != wantKills || starts != 1 || m.stopErr != nil {
					t.Fatalf("failed recovery: kills=%d starts=%d state=%+v", kills, starts, m.State())
				}
			})
		})
	}
}

func TestWrongEndpointRevokesServiceWithoutStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := new(nonceService)
		l := ServiceLauncher{Client: s}
		proc, err := l.Start(t.Context(), coreapi.Bootstrap{})
		if err != nil {
			t.Fatal(err)
		}
		p := proc.(*serviceProc)
		defer p.finish(nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := coreapi.New("")
		c.Close()
		m := &Manager{Bootstrap: fakeBoot, proc: p, client: c, wantRun: true, cancel: cancel, launcher: l}
		go m.superviseWithHealth(ctx, 0, func(*coreapi.Client, context.Context) (coreapi.Health, error) {
			return coreapi.Health{PID: 99}, nil
		})
		time.Sleep(time.Minute)
		synctest.Wait()
		if !p.lostOwnership() || m.Control() != nil || m.proc != p || m.wantRun {
			t.Fatal("service endpoint remained usable or lost its guard")
		}
		m.Stop(t.Context())
		if s.stops != 0 || s.starts != 1 {
			t.Fatalf("foreign endpoint: stops=%d starts=%d", s.stops, s.starts)
		}
	})
}
