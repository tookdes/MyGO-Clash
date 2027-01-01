package service

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestStartNeverReopensQueuedPeerPID(t *testing.T) {
	// The original GUI exited while queued. The same numeric PID now
	// identifies a live process (this test), not a valid launch owner.
	for _, pinned := range []bool{true, false} {
		s := ownedFakeCore(&launchOwner{exited: func() bool { return true }}, "old")
		s.coreIn = nil
		s.coreKill = func() error { t.Fatal("dead claimant stopped incumbent"); return nil }
		peer := Peer{PID: os.Getpid()}
		if pinned {
			peer.monitor = &peerMonitor{refs: 1, owner: &launchOwner{exited: func() bool { return true }, release: func() {}}}
		}
		r := httptest.NewRequest(http.MethodPost, PathCoreStart, strings.NewReader(`{"nonce":"new","previousId":"old"}`))
		w := httptest.NewRecorder()
		s.handleStart(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, peer)))
		if w.Code != http.StatusServiceUnavailable || !s.status().CoreRunning {
			t.Fatalf("pinned=%v status=%d", pinned, w.Code)
		}
		if pinned {
			if peer.monitor.refs != 1 {
				t.Fatal("rejected launch leaked a reference")
			}
			peer.monitor.release()
		}
	}
}

func TestPeerMonitorLifetime(t *testing.T) {
	for _, state := range []http.ConnState{http.StateClosed, http.StateHijacked} {
		s := new(server)
		c, other := net.Pipe()
		defer c.Close()
		defer other.Close()
		dead, releases := false, 0
		m := &peerMonitor{refs: 1, owner: &launchOwner{
			exited: func() bool { return dead }, release: func() { releases++ },
		}}
		s.peers.Store(c, m)
		a, b := m.acquire(), m.acquire()
		if a == nil || b == nil || a == b {
			t.Fatal("keep-alive launches must have distinct fences")
		}
		s.peerState(c, http.StateIdle)
		a.release()
		s.peerState(c, state)
		s.peerState(c, http.StateClosed)
		if b.exited() || releases != 0 {
			t.Fatal("disconnect ended GUI lease")
		}
		dead = true
		if !b.exited() {
			t.Fatal("missed process exit after disconnect")
		}
		b.release()
		if releases != 1 || m.acquire() != nil {
			t.Fatal("monitor leaked, released twice or resurrected")
		}
	}
}
