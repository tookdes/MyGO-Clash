package app

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
)

func TestEasyTierSystemColdApply(t *testing.T) {
	for _, scenario := range []string{"ready", "no-cli", "superseded"} {
		t.Run(scenario, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
			a, l := startupApp(t, mux)
			_, settings, err := a.settings.Update(func(s *config.Settings) {
				s.EasyTier = config.EasyTier{Mode: "system", Interface: "et0", MagicDNS: true, Coexist: true}
			})
			if err != nil {
				t.Fatal(err)
			}
			called := false
			a.core.OnReady = func(ctx context.Context, owner *coreapi.Client) {
				a.et.primeSystem(ctx, owner, func(_ context.Context, iface, _ string) coreapi.EasyTierStatus {
					called = true
					if iface != "et0" || !a.applyMu.TryLock() {
						t.Fatal("wrong interface or CLI under apply lock")
					}
					a.applyMu.Unlock()
					if scenario == "no-cli" {
						return coreapi.EasyTierStatus{Source: "system", Error: "no CLI"}
					}
					if scenario == "superseded" {
						if _, _, err := a.settings.Update(func(s *config.Settings) { s.EasyTier.Interface = "et1" }); err != nil {
							t.Fatal(err)
						}
					}
					return coreapi.EasyTierStatus{Source: "system", BackendState: "Running", IPv4: "10.5.2.1", NativePrefix: "10.5.2.0/24", Hostname: "local"}
				})
			}
			if err := a.core.Start(t.Context(), l); err != nil || !called {
				t.Fatal("did not sample before starting the watcher", err)
			}
			e := settings.EasyTier
			dns, err := a.et.dnsSnapshot(appliedRoutes{easyTier: a.et.cachedRoutes(e)})
			if err != nil || dns == nil || dns.Unavailable != (scenario != "ready") || dns.Hosts["local.et.net"].IsValid() != (scenario == "ready") {
				t.Fatal(dns, err)
			}
		})
	}
}

func TestEasyTierReconcileRetriesUntilCommitted(t *testing.T) {
	a := &App{ctx: t.Context()}
	m := &easyTierManager{a: a}
	owner := new(coreapi.Client)
	after := &enhance.EasyTier{Mode: "system", Routes: []string{"10.0.1.0/24"}}
	now := time.Now()
	// Drop every queued request to model a skipped or failed asynchronous
	// route apply. No timers actually need to run or contact a core.
	poll := func(seconds int, want bool) {
		t.Helper()
		a.applyMu.Lock()
		defer a.applyMu.Unlock()
		m.reconcile(t.Context(), owner, func() bool { return true }, after, now.Add(time.Duration(seconds)*time.Second))
		a.reapply.Lock()
		defer a.reapply.Unlock()
		queued := a.reapply.timer != nil
		if queued {
			a.reapply.timer.Stop()
			a.reapply.timer = nil
		}
		if queued != want {
			t.Fatalf("at %ds queued=%v, want %v", seconds, queued, want)
		}
	}
	a.applyRetry = new(applyRecovery)
	poll(0, false)
	if a.applyRetry == nil {
		t.Fatal("consumed pending apply")
	}
	a.applyRetry = nil
	a.reapply.profile = true
	poll(0, false)
	a.reapply.profile = false
	poll(0, true)
	poll(1, false)
	poll(5, true)
	poll(10, false)
	poll(15, true)
	if a.lastRoutes.easyTier != nil {
		t.Fatal("queueing fabricated a commit")
	}
	a.lastRoutes.easyTier = after
	poll(16, false)
	a.lastRoutes.easyTier = nil
	poll(17, true)
}

func TestEasyTierNamePushDoesNotLockOrOverwriteCommit(t *testing.T) {
	addr, ln := startupSocket(t)
	owner := coreapi.New(addr)
	defer owner.Close()
	a := new(App)
	m := &easyTierManager{a: a}
	mesh := func(host string) *enhance.EasyTier {
		return &enhance.EasyTier{Mode: "system", MagicDNS: true, Routes: []string{"10.5.0.0/24"}, MagicHosts: map[string]netip.Addr{host + ".et.net": netip.MustParseAddr("10.5.0.3")}}
	}
	base, next, newer := mesh("old"), mesh("next"), mesh("newer")
	a.lastRoutes.easyTier = base
	var calls atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != coreapi.PathEasyTierDNS || !a.applyMu.TryLock() {
			t.Error("unexpected full apply or applyMu held over IPC")
			w.WriteHeader(500)
			return
		}
		defer a.applyMu.Unlock()
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(500)
			return
		case 3:
			a.lastRoutes.easyTier = newer
			m.dnsRevision++
		}
		w.WriteHeader(204)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	poll := func(after, want *enhance.EasyTier) {
		t.Helper()
		a.applyMu.Lock()
		defer a.applyMu.Unlock()
		m.reconcile(t.Context(), owner, func() bool { return true }, after, time.Now())
		if a.lastRoutes.easyTier != want || a.reapply.timer != nil {
			t.Fatal("incorrect name-only commit or scheduled a reload")
		}
	}
	poll(next, base)
	poll(base, base) // repair a possible lost response even after a revert
	poll(next, newer)
	poll(next, next)
	poll(next, next)
	if calls.Load() != 4 {
		t.Fatalf("DNS pushes: %d", calls.Load())
	}
}

func TestEasyTierExpiredSystemCacheStaysAuthoritative(t *testing.T) {
	e := config.EasyTier{Mode: "system", Interface: "et0", MagicDNS: true}
	m := &easyTierManager{iface: e.Interface, expires: time.Now().Add(time.Minute), snapshot: coreapi.EasyTierStatus{
		Source: "system", BackendState: "Running", IPv4: "10.5.0.2", NativePrefix: "10.5.0.0/24", Hostname: "local",
	}}
	if hosts := m.cachedRoutes(e).MagicHosts; len(hosts) != 1 {
		t.Fatal(hosts)
	}
	e.Interface = "et1"
	if len(m.cachedRoutes(e).MagicHosts) != 0 {
		t.Fatal("reused a different network")
	}
	e.Interface = "et0"
	m.expires = time.Now().Add(-time.Second)
	if got := m.cachedRoutes(e); got == nil || !got.MagicDNS || len(got.MagicHosts)+len(got.Routes) != 0 {
		t.Fatal(got)
	}
}
