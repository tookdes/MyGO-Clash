package service

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"testing/synctest"
)

type incumbentTransport struct{ t *testing.T }

func (tr incumbentTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.URL.Path != PathStatus {
		tr.t.Fatalf("attempted start over an incumbent: %s", r.URL)
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"coreRunning":true,"corePid":42}`))}, nil
}

func TestManagedStartNeverEvictsIncumbent(t *testing.T) {
	c := &Client{hc: &http.Client{Transport: incumbentTransport{t}}}
	if _, err := c.StartCore(t.Context(), StartRequest{Nonce: "new"}); err == nil {
		t.Fatal("client accepted running helper core")
	}
	synctest.Test(t, func(t *testing.T) {
		// Another client started a core between the status check and POST.
		s := &server{core: &exec.Cmd{Process: &os.Process{Pid: 42}}, coreDone: make(chan struct{}), coreID: "other"}
		s.coreKill = func() error { t.Fatal("killed another launch"); return nil }
		w := httptest.NewRecorder()
		s.handleStart(w, httptest.NewRequest(http.MethodPost, PathCoreStart, strings.NewReader(`{"nonce":"new"}`)))
		if w.Code != http.StatusConflict || s.status().CoreID != "other" {
			t.Fatal("managed start replaced an incumbent", w.Code)
		}
	})
}

func TestServiceDistinguishesStopFromCrash(t *testing.T) {
	s := &server{core: &exec.Cmd{Process: &os.Process{Pid: 42}}, coreDone: make(chan struct{}), coreErr: "exit status 1"}
	close(s.coreDone)
	if s.status().CoreError == "" {
		t.Fatal("lost unsolicited exit reason")
	}
	if err := s.stopCore(); err != nil || s.status().CoreError != "" {
		t.Fatal("deliberate stop reported as a crash", err)
	}
}
