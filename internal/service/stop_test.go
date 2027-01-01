package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type fakeCorePipe struct{ done chan struct{} }

func (f fakeCorePipe) Close() error              { close(f.done); return nil }
func (fakeCorePipe) Write(p []byte) (int, error) { return len(p), nil }

func TestUnconfirmedCoreExit(t *testing.T) {
	for _, killErr := range []error{nil, errors.New("kill denied")} {
		synctest.Test(t, func(t *testing.T) {
			done := make(chan struct{})
			cmd := &exec.Cmd{Process: &os.Process{Pid: 42}}
			s := &server{core: cmd, coreDone: done, coreID: "old", owner: &launchOwner{exited: func() bool { return true }}}
			kills := 0
			s.coreKill = func() error {
				kills++
				if st := s.status(); !st.CoreRunning || st.CorePID != 42 {
					t.Fatalf("lost PID before Kill: %+v", st)
				}
				return killErr
			}
			monitor := &peerMonitor{refs: 1, owner: &launchOwner{exited: func() bool { return false }, release: func() {}}}
			defer monitor.release()
			for _, handler := range []http.HandlerFunc{s.handleStop, s.handleStart} {
				w := httptest.NewRecorder()
				start := time.Now()
				r := httptest.NewRequest(http.MethodPost, "/?pid=42&coreId=old", strings.NewReader(`{"nonce":"new","previousId":"old"}`))
				handler(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, Peer{PID: os.Getpid(), monitor: monitor})))
				if w.Code != http.StatusInternalServerError || time.Since(start) > 7*time.Second || s.core != cmd || s.coreDone != done || !s.status().CoreRunning {
					t.Fatalf("unconfirmed stop: %d %s, status=%+v", w.Code, w.Body, s.status())
				}
				if killErr != nil && !strings.Contains(w.Body.String(), killErr.Error()) {
					t.Fatalf("missing Kill error: %s", w.Body)
				}
			}
			if monitor.refs != 1 {
				t.Fatal("failed replacement leaked its GUI reference")
			}
			close(done)
			if err := s.stopCore(); err != nil || s.core != nil || kills != 2 || s.status().CoreRunning {
				t.Fatalf("late exit: err=%v, kills=%d, status=%+v", err, kills, s.status())
			}
		})
	}
}

func TestStopOnlyOwnedCore(t *testing.T) {
	for _, tc := range []struct {
		query string
		code  int
		stops bool
	}{
		{"?pid=42&coreId=old", 204, false}, {"?pid=42&coreId=current", 204, true}, {"?coreId=current", 400, false},
		{"?pid=41&coreId=current", 204, false}, {"?pid=bad", 400, false}, {"?pid=0", 400, false}, {"?pid=42", 400, false}, {"", 400, false},
	} {
		s := &server{core: &exec.Cmd{Process: &os.Process{Pid: 42}}, coreDone: make(chan struct{}), coreID: "current"}
		if s.status().CoreID != "current" {
			t.Fatal("missing launch identity")
		}
		s.coreIn = fakeCorePipe{s.coreDone}
		r := httptest.NewRequest(http.MethodPost, PathCoreStop+tc.query, nil)
		w := httptest.NewRecorder()
		s.handleStop(w, r)
		if w.Code != tc.code || (s.core == nil) != tc.stops || (s.status().CoreID == "") != tc.stops {
			t.Errorf("%s: status=%d stopped=%t", tc.query, w.Code, s.core == nil)
		}
	}
}
