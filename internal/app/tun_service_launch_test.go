package app

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/service"
)

type tunTestLauncher struct {
	mode   string
	starts int
	err    error
}

func (l *tunTestLauncher) Mode() string { return l.mode }
func (l *tunTestLauncher) Start(context.Context, coreapi.Bootstrap) (coremgr.Process, error) {
	l.starts++
	return nil, l.err
}

func TestDarwinTUNLaunchPolicy(t *testing.T) {
	svc, side := &tunTestLauncher{mode: "service"}, &tunTestLauncher{mode: "sidecar"}
	required := checkedServiceLauncher{Launcher: svc}
	healthy := ServiceState{Installed: true}
	transient := ServiceState{Installed: true, Error: "timeout"}
	live := coremgr.State{Status: coremgr.StatusRunning, Mode: "service", Privileged: true}
	for _, tt := range []struct {
		name, os, mode string
		tun            bool
		status         ServiceState
		current        coremgr.State
		want           string
		keep, fallback bool
	}{
		{"explicit service initial probe lost", "darwin", "service", true, transient, coremgr.State{}, "service", false, false},
		{"explicit service even without tun", "darwin", "service", false, transient, coremgr.State{}, "service", false, false},
		{"auto tun initial probe lost", "darwin", "auto", true, transient, coremgr.State{}, "service", false, false},
		{"wake probe lost while privileged core live", "darwin", "auto", true, transient, live, "service", true, false},
		{"wake probe healthy stays privileged if start later fails", "darwin", "service", true, healthy, live, "service", false, false},
		{"do not preserve sidecar as TUN", "darwin", "service", true, transient, coremgr.State{Status: coremgr.StatusRunning, Mode: "sidecar"}, "service", false, false},
		{"auto mixed only may fall back", "darwin", "auto", false, healthy, live, "service", false, true},
		{"auto mixed no helper", "darwin", "auto", false, transient, coremgr.State{}, "sidecar", false, false},
		{"explicit sidecar unchanged", "darwin", "sidecar", true, healthy, live, "sidecar", false, false},
		{"windows unchanged", "windows", "service", true, healthy, live, "service", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := planCoreLaunch(tt.os, tt.mode, tt.tun, tt.status, tt.current, required, side)
			if p.primary.Mode() != tt.want || p.keepRunning != tt.keep || (p.fallback != nil) != tt.fallback {
				t.Fatalf("got %s keep=%v fallback=%v", p.primary.Mode(), p.keepRunning, p.fallback != nil)
			}
		})
	}
}

func TestDarwinRequiredServiceRecoversInServiceMode(t *testing.T) {
	var good bool
	rev := service.Revision - 1
	launched := errors.New("mock service start reached")
	s := &tunTestLauncher{mode: "service", err: launched}
	side := &tunTestLauncher{mode: "sidecar"}
	required := checkedServiceLauncher{Launcher: s, status: func(context.Context) (service.Status, error) {
		if !good {
			return service.Status{}, context.DeadlineExceeded
		}
		return service.Status{Revision: rev}, nil
	}}
	p := planCoreLaunch("darwin", "service", true, ServiceState{}, coremgr.State{}, required, side)
	// Same launcher is retained by the supervisor. A preflight failure
	// must not send StartCore, nor manufacture an ambiguous process guard.
	attempt := func() error {
		proc, err := p.primary.Start(t.Context(), coreapi.Bootstrap{})
		if proc != nil {
			t.Fatal("unowned process from preflight")
		}
		return err
	}
	if err := attempt(); !errors.Is(err, context.DeadlineExceeded) || s.starts != 0 || p.fallback != nil {
		t.Fatal("time-out replaced TUN or attempted mutation", err)
	}
	good = true
	if err := attempt(); err == nil || s.starts != 0 {
		t.Fatal("incompatible service accepted", err)
	}
	rev = service.Revision
	if err := attempt(); !errors.Is(err, launched) || s.starts != 1 || side.starts != 0 || p.fallback != nil {
		t.Fatal("recovery did not stay in the privileged launcher", err)
	}
}

// A green health endpoint is not proof post-sleep routes survived. Drive the
// real serialization and retry scheduler with a mock local helper, never TUN.
func TestDeferredDarwinServiceRecovery(t *testing.T) {
	for _, scenario := range []string{"wake", "manual supersedes wake", "disable TUN", "change mode", "replacement", "shutdown", "stop in flight", "changed during probe"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				a := &App{ctx: ctx}
				want := restartIntent{mode: "service", tun: true, pid: 17, started: time.Now()}
				svcReady := false
				launches, checks := 0, 0
				selectPlan := func(context.Context) coreLaunchPlan {
					checks++
					if scenario == "changed during probe" && svcReady {
						want.tun = false
					}
					return coreLaunchPlan{required: true, serviceReady: svcReady, keepRunning: !svcReady}
				}
				run := func(context.Context, coreLaunchPlan) error {
					launches++
					if scenario == "stop in flight" && launches == 1 {
						return coremgr.ErrServiceStopPending
					}
					return nil
				}
				request := func() error {
					a.startMu.Lock()
					defer a.startMu.Unlock()
					return a.startWithRecoveryLocked(ctx, func() restartIntent { return want }, selectPlan, run)
				}
				if err := request(); !errors.Is(err, errServiceRestartDeferred) {
					t.Fatalf("reported completed before helper ready: %v", err)
				}
				advance := func(d time.Duration) { time.Sleep(d); synctest.Wait() }
				advance(3 * time.Second)
				inspect := func() (int, int) { a.startMu.Lock(); defer a.startMu.Unlock(); return checks, launches }
				if ck, ln := inspect(); ck != 2 || ln != 0 {
					t.Fatalf("tore down existing healthy core: checks=%d launches=%d", ck, ln)
				}
				if scenario == "manual supersedes wake" {
					if err := request(); !errors.Is(err, errServiceRestartDeferred) {
						t.Fatal(err)
					}
				}
				a.startMu.Lock()
				switch scenario {
				case "disable TUN":
					want.tun = false
				case "change mode":
					want.mode = "sidecar"
				case "replacement":
					want.pid++
				case "shutdown":
					cancel()
				}
				svcReady = true
				a.startMu.Unlock()
				advance(2 * time.Minute)
				expected := 0
				switch scenario {
				case "wake", "manual supersedes wake":
					expected = 1
				case "stop in flight":
					expected = 2
				}
				if _, ln := inspect(); ln != expected {
					t.Fatalf("unexpected restorations %d, want %d", ln, expected)
				}
				n, _ := inspect()
				advance(2 * time.Minute)
				if ck, _ := inspect(); n != ck {
					t.Fatalf("orphan probe after decision: %d -> %d", n, ck)
				}
			})
		})
	}
}

func TestDarwinServiceUninstallReleasesTUNRequirement(t *testing.T) {
	for _, mode := range []string{"auto", "service", "sidecar"} {
		st := config.Defaults()
		st.CoreMode = mode
		st.Tun.Enabled = true
		serviceUninstalled("darwin", &st)
		want := mode
		if mode == "service" {
			want = "auto"
		}
		side := &tunTestLauncher{mode: "sidecar"}
		p := planCoreLaunch("darwin", st.CoreMode, st.Tun.Enabled, ServiceState{}, coremgr.State{}, checkedServiceLauncher{}, side)
		if st.CoreMode != want || st.Tun.Enabled || p.required || p.primary != side {
			t.Fatalf("after uninstall %s became %s, tun=%v required=%v", mode, st.CoreMode, st.Tun.Enabled, p.required)
		}
	}
}
