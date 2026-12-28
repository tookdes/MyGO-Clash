package service

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
)

type fakeCorePipe struct{ done chan struct{} }

func (f fakeCorePipe) Close() error              { close(f.done); return nil }
func (fakeCorePipe) Write(p []byte) (int, error) { return len(p), nil }

func TestStopOnlyOwnedCore(t *testing.T) {
	for _, tc := range []struct {
		query string
		code  int
		stops bool
	}{
		{"?pid=41", 204, false}, {"?pid=bad", 400, false}, {"?pid=0", 400, false}, {"?pid=42", 204, true}, {"", 204, true},
	} {
		s := &server{core: &exec.Cmd{Process: &os.Process{Pid: 42}}, coreDone: make(chan struct{})}
		s.coreIn = fakeCorePipe{s.coreDone}
		r := httptest.NewRequest(http.MethodPost, PathCoreStop+tc.query, nil)
		w := httptest.NewRecorder()
		s.handleStop(w, r)
		if w.Code != tc.code || (s.core == nil) != tc.stops {
			t.Errorf("%s: status=%d stopped=%t", tc.query, w.Code, s.core == nil)
		}
	}
}
