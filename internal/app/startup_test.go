package app

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/tools"
)

func TestStartupListenerVerification(t *testing.T) {
	for _, tc := range []struct {
		port                  int
		requested, actual, ok bool
	}{
		{7897, false, false, true}, {7897, true, true, true}, {7897, true, false, false}, {7897, false, true, false}, {0, true, true, false}, {7898, false, false, false},
	} {
		err := verifyListeners(t.Context(), nil, coreapi.ApplyResponse{MixedPort: tc.port, TunEnabled: &tc.actual}, 7897, tc.requested)
		if (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestHomeDoesNotProbeBeforeReady(t *testing.T) {
	a := newDashTestApp(t)
	a.core = &coremgr.Manager{}
	m := &mainUI{a: a, page: "home", st: config.Defaults()}
	// Even a very old health response is not a signal to start testing.
	m.state.Core = coremgr.State{Status: coremgr.StatusRunning, StartedAt: time.Now().Add(-time.Hour)}
	tt := ui.NewTester(func() {
		m.pal = mainPalette(false, false, "", "")
		m.ensure()
		m.palSig.Set(m.pal)
		m.ipCard()
		m.testCard()
	}, 1080, 720)
	tt.Frame()
	tt.Frame()
	if m.home.sitesBusy != 0 || len(m.cty.ips) != 0 || m.cty.sitesRun != 0 || m.cty.speedBusy {
		t.Fatal("startup checks ran without readiness")
	}
	if _, _, _, err := a.probeContext(t.Context()); !errors.Is(err, coremgr.ErrNotRunning) {
		t.Fatalf("no direct fallback: %v", err)
	}
	testSites(t.Context(), "", nil, func(tools.SiteResult) { t.Error("unproxied site check") })
	m.home.sitesBusy = 1
	m.home.testingNode.Set("node")
	m.cty.sitesBusy = true
	m.cty.checking["x"] = true
	m.cty.ips["global"] = &exitIP{loading: true}
	m.resetChecks()
	if m.cty.sitesBusy || len(m.cty.ips)+len(m.cty.checking) != 0 || m.home.testingNode.Peek() != "" || m.home.sitesBusy != 0 {
		t.Fatal("old checks left the new session busy")
	}
}

func TestRouteObservationOnlyChangesEffectiveRouting(t *testing.T) {
	s := config.Defaults()
	st := coreapi.TailscaleStatus{Source: "system", BackendState: "Running", Interface: "utun9", MagicDNSSuffix: "example.test"}
	if routing(s, st) != "" {
		t.Fatal("disabled network would reload the core")
	}
	s.Tailscale.Mode = "system"
	s.Tailscale.Coexist = true
	k := routing(s, st)
	if k == "" {
		t.Fatal("missing active route")
	}
	st.Routes = []string{"10.1.0.0/16"}
	if routing(s, st) != k {
		t.Fatal("system mode ignores advertised routes")
	}
	st.BackendState = "Stopped"
	if routing(s, st) != "" {
		t.Fatal("retained stopped system route")
	}
}

func TestRestartClicksAreNotQueued(t *testing.T) {
	a := new(App)
	release := make(chan struct{})
	var runs atomic.Int32
	start := func() { runs.Add(1); <-release }
	if !a.tryRestart(start) {
		t.Fatal("initial restart not accepted")
	}
	for range 20 {
		if a.tryRestart(start) {
			t.Error("overlapping restart accepted")
		}
	}
	close(release)
	a.startMu.Lock()
	defer a.startMu.Unlock()
	if runs.Load() != 1 {
		t.Fatalf("ran %d restarts", runs.Load())
	}
}
