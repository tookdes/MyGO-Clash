package coremgr

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/service"
)

type nonceService struct {
	lostStart
	change func(*service.Status)
	id     string
	stops  int
}

func (s *nonceService) StartCore(_ context.Context, req service.StartRequest) (service.Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.starts++
	if req.Nonce == "" || req.CoreID() == req.Nonce || req.CoreID() == s.id {
		panic("missing, exposed or reused launch nonce")
	}
	s.id = req.CoreID()
	if s.starts > 1 {
		return service.Status{}, io.ErrUnexpectedEOF // no actual health dial
	}
	s.status = service.Status{Revision: service.Revision, UpdateKey: service.UpdateKey, Updates: service.UpdateKey != "",
		PID: 7, StartedAt: time.Now(), CoreRunning: true, CorePID: 42, CoreID: s.id}
	if s.change != nil {
		s.change(&s.status)
	}
	return service.Status{}, io.ErrUnexpectedEOF
}

func (s *nonceService) StopCoreInstance(_ context.Context, pid int, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pid != 42 || id != s.id || id != s.status.CoreID {
		panic("stop did not target the verified launch")
	}
	s.stops++
	s.status = service.Status{}
	return nil
}

func TestLostReplyLaunchIdentity(t *testing.T) {
	for name, change := range map[string]func(*service.Status){
		"matching":    nil,
		"legacy":      func(st *service.Status) { st.CoreID = "" },
		"replacement": func(st *service.Status) { st.CoreID = "other" },
		"wrong key":   func(st *service.Status) { st.UpdateKey += "other" },
		"updates":     func(st *service.Status) { st.Updates = !st.Updates },
		"revision":    func(st *service.Status) { st.Revision-- },
		"no service":  func(st *service.Status) { st.PID = 0 },
		"no epoch":    func(st *service.Status) { st.StartedAt = time.Time{} },
		"no core":     func(st *service.Status) { st.CorePID = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &nonceService{change: change}
				proc, err := (ServiceLauncher{Client: s}).Start(t.Context(), coreapi.Bootstrap{})
				p := proc.(*serviceProc)
				defer p.finish(nil)
				if change == nil {
					if err != nil || p.PID() != 42 || !p.verifiedLaunch() {
						t.Fatalf("matching launch not recovered: %v", err)
					}
					s.status.CoreID = "replacement" // same service and PID
				} else if !errors.Is(err, io.ErrUnexpectedEOF) || p.verifiedLaunch() {
					t.Fatalf("unverified launch recovered: %v", err)
				}
				if p.Stop(t.Context()) == nil || exited(p) || s.stops != 0 {
					t.Fatal("unverified core stopped or guard released")
				}
				s.status.CoreID = s.id
				if p.Stop(t.Context()) == nil || s.stops != 0 {
					t.Fatal("revoked ownership restored")
				}
			})
		})
	}
}

func TestLateLaunchProofUnblocksSupervisor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &nonceService{lostStart: lostStart{err: context.DeadlineExceeded}}
		m := &Manager{Bootstrap: fakeBoot}
		defer m.Stop(t.Context())
		if err := m.Start(t.Context(), ServiceLauncher{Client: s}); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("start: %v", err)
		}
		time.Sleep(12 * time.Second)
		synctest.Wait()
		if s.starts != 1 || s.stops != 0 {
			t.Fatal("timeout alone authorized recovery")
		}
		s.mu.Lock()
		s.err = nil
		s.mu.Unlock()
		time.Sleep(12 * time.Second)
		synctest.Wait()
		if s.starts != 2 || s.stops != 1 {
			t.Fatalf("late recovery: starts=%d stops=%d", s.starts, s.stops)
		}
	})
}

func TestApplyReplayOnlyWithoutOnReady(t *testing.T) {
	m := new(Manager)
	req := coreapi.ApplyRequest{Config: "secret: test"}
	m.rememberForReplay(req)
	if m.replay == nil || m.replay.Config != req.Config {
		t.Fatal("standalone manager lost replay configuration")
	}
	m.OnReady = func(context.Context, *coreapi.Client) {}
	m.rememberForReplay(req)
	if m.replay != nil {
		t.Fatal("app manager retained plaintext configuration")
	}
}
