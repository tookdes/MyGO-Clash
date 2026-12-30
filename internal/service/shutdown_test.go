package service

import (
	"context"
	"net"
	"net/http"
	"os/exec"
	"testing"
	"time"
)

func TestShutdownCancelsRequestsBeforeDrain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &server{core: &exec.Cmd{}, coreDone: make(chan struct{})}
	s.coreIn = fakeCorePipe{s.coreDone}
	canceled := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Like handleStart, hold the lifecycle lock until canceled. Then
		// keep the HTTP stream alive to prove cleanup doesn't await drain.
		s.lifecycle.Lock()
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		s.lifecycle.Unlock()
		close(canceled)
		<-release
	})
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, ln, h) }()
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + ln.Addr().String() + "/logs")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	cancel()
	deadline := time.After(2 * time.Second)
	select {
	case <-canceled:
	case <-deadline:
		t.Fatal("request context not canceled")
	}
	select {
	case err := <-done:
		if err != nil || s.core != nil {
			t.Fatalf("core not stopped: %v", err)
		}
	case <-deadline:
		t.Fatal("core stop blocked on HTTP drain")
	}
}
