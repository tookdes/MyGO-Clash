package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
)

// Exercise both sides of a partial commit: no proxy should ever be exported
// when mixed is down, but an existing TUN must not be marked offline for it.
func TestMixedRepairKeepsIndependentTunnel(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		tun, live, supersede, manualOff bool
	}{
		{name: "proxy only"}, {name: "tunnel", tun: true}, {name: "runtime", tun: true, live: true},
		{name: "later commit", live: true, supersede: true}, {name: "manual off", manualOff: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls, fixes atomic.Int32
			var receipt atomic.Pointer[coreapi.ApplyResponse]
			var down, wrong atomic.Bool
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
				h := coreapi.Health{PID: 42, Features: 1, Privileged: tc.tun}
				if id := r.URL.Query().Get("apply"); id != "" {
					if res := receipt.Load(); res != nil && res.ID == id {
						h.Receipt = res
						h.ConfigHash = res.ConfigHash
						h.AppliedAt = time.Now()
					}
					if wrong.Load() {
						h.PID++
					}
				}
				_ = json.NewEncoder(w).Encode(h)
			})
			respond := func(id string) *coreapi.ApplyResponse {
				res := &coreapi.ApplyResponse{ID: id, ConfigHash: "test", MixedRepairPort: 7897, MixedPort: 7897, MixedChecked: true, TunEnabled: &tc.tun}
				if down.Load() {
					res.MixedPort = 0
					res.MixedError = "handshake failed"
				}
				if tc.tun {
					res.TunState = &coreapi.TunState{Device: "mock", Routes: []netip.Prefix{netip.MustParsePrefix("128.0.0.0/1")}}
				}
				receipt.Store(res)
				return res
			}
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				var req coreapi.ApplyRequest
				if json.NewDecoder(r.Body).Decode(&req) != nil || req.ID == "" {
					t.Error("apply not identified")
				}
				calls.Add(1)
				_ = json.NewEncoder(w).Encode(respond(req.ID))
			})
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
			mux.HandleFunc(coreapi.PathRepairMixed, func(w http.ResponseWriter, r *http.Request) {
				var id string
				if json.NewDecoder(r.Body).Decode(&id) != nil || id != receipt.Load().ID {
					t.Error("attempted stale repair")
					w.WriteHeader(409)
					return
				}
				fixes.Add(1)
				if respond(id).MixedError != "" {
					http.Error(w, "handshake failed", 503)
					return
				}
				w.WriteHeader(204)
			})
			a, l := startupApp(t, mux)
			var enabled atomic.Bool
			a.setSysProxy = func(p sysproxy.Proxy) error { enabled.Store(p.Enabled); return nil }
			a.probeTun = func(want *coreapi.TunState) (tunObservation, error) {
				return tunObservation{up: true, routes: map[netip.Prefix]bool{want.Routes[0]: true}}, nil
			}
			if _, _, err := a.settings.Update(func(s *config.Settings) {
				s.SystemProxy.Enabled = true
				s.SystemProxy.Guard = true
				s.Tun.Enabled = tc.tun
			}); err != nil {
				t.Fatal(err)
			}
			if err := a.core.Start(t.Context(), l); err != nil || !enabled.Load() {
				t.Fatal("initial apply", err)
			}
			down.Store(true)
			if tc.live {
				session, c := a.core.Checks()
				a.repairMixed(session, c, a.mixedID)
			} else if err := a.applyConfig(t.Context()); (err == nil) != tc.tun {
				t.Fatal("unexpected partial commit result", err)
			}
			pending := func() *mixedOutage {
				t.Helper()
				a.applyMu.Lock()
				defer a.applyMu.Unlock()
				p := a.mixedRetry
				if p == nil || a.applyRetry != nil {
					t.Fatal("expected listener-only recovery")
				}
				p.timer.Stop()
				return p
			}
			p := pending()
			if s := a.snapshot(); s.Ready != tc.tun || s.Tun != tc.tun || s.MixedPort != 0 || s.SystemProxy || s.ConfigError == "" || a.mixedAddr() != "" || a.probe() != nil || enabled.Load() || !a.settings.Get().SystemProxy.Enabled {
				t.Fatalf("unsafe partial commit: %+v", s)
			}
			if tc.supersede {
				down.Store(false)
				if err := a.applyConfig(t.Context()); err != nil {
					t.Fatal(err)
				}
				before := fixes.Load()
				a.resumeMixed(p)
				if fixes.Load() != before || !enabled.Load() {
					t.Fatal("obsolete repair won")
				}
				return
			}
			before := calls.Load()
			// A rejected TUN enable increments the epoch without a new apply.
			// Mixed recovery must not silently stop on this unrelated change.
			a.tunEpoch.Add(1)
			for range 6 {
				a.resumeMixed(p)
				p = pending()
			}
			if p.delay < time.Minute || calls.Load() != before || enabled.Load() {
				t.Fatal("full configuration replay or retry storm")
			}
			if tc.manualOff {
				if _, err := a.requestSystemProxy(t.Context(), false); err != nil {
					t.Fatal(err)
				}
			}
			down.Store(false)
			wrong.Store(true)
			a.resumeMixed(p)
			p = pending()
			if enabled.Load() || a.snapshot().MixedPort != 0 {
				t.Fatal("repaired on the wrong PID")
			}
			wrong.Store(false)
			a.resumeMixed(p)
			if s := a.snapshot(); !s.Ready || s.Tun != tc.tun || s.ConfigError != "" || s.MixedPort != 7897 || s.SystemProxy == tc.manualOff || enabled.Load() == tc.manualOff || l.starts.Load() != 1 || calls.Load() != before || a.mixedRetry != nil {
				t.Fatalf("wrong repaired state %+v", s)
			}
		})
	}
}

func TestApplyCircuitAndBusyProbe(t *testing.T) {
	var delay time.Duration
	for _, sec := range []int{3, 6, 12, 24, 48, 300, 600, 900, 900} {
		delay = recoveryDelay(delay, false)
		if delay != time.Duration(sec)*time.Second {
			t.Fatal(delay)
		}
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	a := &App{}
	p := new(applyRecovery)
	a.prepareApplyRetry(p, &coreapi.APIError{Status: 409, Message: "mixed TCP: occupied"}, port)
	if p.busyPort != port || mixedPortAvailable(t.Context(), port) {
		t.Fatal("busy listener not detected")
	}
	ln.Close()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if mixedPortAvailable(t.Context(), port) {
		t.Fatal("UDP half busy")
	}
	pc.Close()
	if !mixedPortAvailable(t.Context(), port) {
		t.Fatal("port did not become available")
	}
}

func TestRejectOnlySubmittedSubscription(t *testing.T) {
	var body atomic.Value
	body.Store("proxies: [{name: node, type: socks5, server: 192.0.2.1, port: 1080}]\nrules: ['MATCH,node']\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body.Load()) }))
	defer srv.Close()
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
	var reject atomic.Bool
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		if reject.Load() {
			http.Error(w, "invalid profile", 400)
			return
		}
		fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
	})
	a, l := startupApp(t, mux)
	ctx := t.Context()
	p, err := a.profiles.Create(ctx, profiles.NewProfile{Type: profiles.TypeRemote, URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Subscriptions.Rollback = true }); err != nil {
		t.Fatal(err)
	}
	if err := a.profiles.SetCurrent(p.UID); err != nil {
		t.Fatal(err)
	}
	if err := a.core.Start(ctx, l); err != nil {
		t.Fatal(err)
	}
	update := func(port int) {
		t.Helper()
		body.Store(fmt.Sprintf("proxies: [{name: node, type: socks5, server: 192.0.2.1, port: %d}]\nrules: ['MATCH,node']\n", port))
		if _, err := a.profiles.Update(ctx, p.UID, nil); err != nil {
			t.Fatal(err)
		}
	}
	failure := func() *profileApplyError {
		t.Helper()
		var rejected *profileApplyError
		if err := a.applyConfig(ctx); !errors.As(err, &rejected) {
			t.Fatal(err)
		}
		return rejected
	}
	rollback := func(f *profileApplyError) bool { return a.rollbackFailedProfile(f.ctx, f.err, f.uid, f.hash) }
	update(1081)
	reject.Store(true)
	stale := failure()
	update(1082)
	update(1081)
	if rollback(stale) {
		t.Fatal("late failure rolled back a newer generation with identical bytes")
	}
	if !rollback(failure()) || rollback(failure()) {
		t.Fatal("automatic rollback not one-shot")
	}
	if got, err := a.profiles.Content(p.UID); err != nil || !strings.Contains(string(got), "port: 1080") {
		t.Fatalf("rolled back to an unconfirmed candidate: %s %v", got, err)
	}
	update(1083)
	reject.Store(false)
	if err := a.applyConfig(ctx); err != nil {
		t.Fatal(err)
	}
	reject.Store(true)
	if rollback(failure()) {
		t.Fatal("unrelated failure rolled back an accepted version")
	}
}
