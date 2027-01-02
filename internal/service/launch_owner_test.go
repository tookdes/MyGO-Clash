package service

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func ownedFakeCore(owner *launchOwner, id string) *server {
	done := make(chan struct{})
	return &server{core: &exec.Cmd{Process: &os.Process{Pid: 42}}, coreDone: done,
		coreIn: fakeCorePipe{done}, coreID: id, owner: owner}
}

// Only the GUI stand-in is a real process. No service, core or system
// configuration is used. Its lifetime must outlast individual RPCs.
func TestGUIProcessLease(t *testing.T) {
	if os.Getenv("MYGO_TEST_GUI_STANDIN") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestGUIProcessLease$")
	hideWindow(cmd)
	cmd.Env = append(os.Environ(), "MYGO_TEST_GUI_STANDIN=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	owner, err := trackPeer(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.release()
	s := ownedFakeCore(owner, "first")
	req := StartRequest{Nonce: "next", PreviousID: "first"}
	if s.canStartLocked(req) {
		t.Fatal("a second GUI could evict a live one")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if !s.canStartLocked(req) || s.canStartLocked(StartRequest{PreviousID: "stale"}) {
		t.Fatal("failed to distinguish the orphan from an unobserved generation")
	}
}

type launchTransport func(*http.Request) (*http.Response, error)

func (f launchTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClaimRequiresCurrentHelperAndObservedGeneration(t *testing.T) {
	s := ownedFakeCore(&launchOwner{exited: func() bool { return false }}, "live")
	st := s.status()
	posts := 0
	c := &Client{hc: &http.Client{Transport: launchTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		switch r.URL.Path {
		case PathStatus:
			writeJSON(w, st)
		case PathCoreStart:
			posts++
			var req StartRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PreviousID != "live" || req.Nonce != "new" {
				t.Fatal("missing observed generation", err)
			}
			r.Body, _ = r.GetBody()
			s.handleStart(w, r)
			if w.Code != http.StatusConflict {
				t.Fatalf("live owner not protected: %d", w.Code)
			}
		default:
			t.Fatalf("unexpected request %s", r.URL)
		}
		return w.Result(), nil
	})}}
	st.Revision--
	if _, err := c.StartCore(t.Context(), StartRequest{Nonce: "new"}); err == nil || posts != 0 {
		t.Fatal("old helper received a launch request")
	}
	st.Revision++
	if _, err := c.StartCore(t.Context(), StartRequest{Nonce: "new"}); err == nil || posts != 1 || !s.status().CoreRunning {
		t.Fatal("active owner displaced")
	}
}

func TestOrphanReaping(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dead, released atomic.Bool
		owner := &launchOwner{exited: dead.Load, release: func() { released.Store(true) }}
		s := ownedFakeCore(owner, "old")
		go s.watchOwner(owner, s.coreDone)
		time.Sleep(time.Hour) // silent GUI, no status or health requests
		synctest.Wait()
		if !s.status().CoreRunning || released.Load() {
			t.Fatal("inactivity treated as exit")
		}
		dead.Store(true)
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if s.status().CoreRunning || s.owner != nil || !released.Load() {
			t.Fatal("orphan or process handle left behind")
		}
	})
}

func TestConcurrentOrphanClaims(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		released := false
		old := &launchOwner{exited: func() bool { return true }, release: func() { released = true }}
		s := ownedFakeCore(old, "old")
		go s.watchOwner(old, s.coreDone)
		winners := 0
		var wg sync.WaitGroup
		for _, id := range []string{"one", "two"} {
			wg.Go(func() {
				s.lifecycle.Lock()
				defer s.lifecycle.Unlock()
				if !s.canStartLocked(StartRequest{Nonce: id, PreviousID: "old"}) {
					return
				}
				if err := s.stopCoreLocked(); err != nil {
					t.Error(err)
					return
				}
				winners++
				// Model the next launch reusing the same core PID.
				next := ownedFakeCore(&launchOwner{exited: func() bool { return false }}, id)
				s.core, s.coreIn, s.coreDone, s.coreID, s.owner = next.core, next.coreIn, next.coreDone, next.coreID, next.owner
			})
		}
		wg.Wait()
		time.Sleep(time.Minute)
		synctest.Wait()
		if winners != 1 || !released || s.owner == nil || !s.status().CoreRunning {
			t.Fatal("multiple winners or stale reaper affected the replacement")
		}
	})
}
