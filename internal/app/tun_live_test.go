package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/service"
)

func TestTunObservationRequiresActualRoutes(t *testing.T) {
	addr := netip.MustParseAddr("198.18.0.1")
	route := netip.MustParsePrefix("128.0.0.0/1")
	v6 := netip.MustParsePrefix("8000::/1")
	want := &coreapi.TunState{Device: "utun4", Addresses: []netip.Addr{addr}, Routes: []netip.Prefix{route, v6}}
	o := tunObservation{addresses: map[netip.Addr]bool{addr: true}, routes: map[netip.Prefix]bool{route: true}}
	if o.check(want) == nil {
		t.Fatal("accepted down device")
	}
	o.up = true
	if err := o.check(want); err == nil || !strings.Contains(err.Error(), "8000::/1") {
		t.Fatal("ignored missing IPv6 route", err)
	}
	o.routes[v6] = true
	if err := o.check(want); err != nil {
		t.Fatal(err)
	}
	delete(o.addresses, addr)
	if o.check(want) == nil {
		t.Fatal("accepted reused interface name without listener IP")
	}
}

func TestLiveTunRecovery(t *testing.T) {
	for _, scenario := range []string{"wake", "route gone", "wrong key", "probe error", "disable during check", "deferred", "failed reopen", "lost response", "initial route missing"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			var opens, applies atomic.Int32
			var available, routed atomic.Bool
			available.Store(scenario != "deferred")
			routed.Store(scenario != "initial route missing")
			rev := coreapi.RuleRevision{ConfigHash: "test", AppliedAt: time.Now().UTC()}
			prefix := netip.MustParsePrefix("128.0.0.0/1")
			respond := func(w http.ResponseWriter, enabled bool, name string) {
				res := coreapi.ApplyResponse{MixedPort: 7897, TunEnabled: &enabled}
				if enabled {
					res.TunState = &coreapi.TunState{Revision: rev, Device: name, Routes: []netip.Prefix{prefix}}
				}
				_ = json.NewEncoder(w).Encode(res)
			}
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `{"pid":42,"features":1,"privileged":true}`)
			})
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, _ *http.Request) {
				applies.Add(1)
				respond(w, true, "utun3")
			})
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `{"proxies":{"G":{"type":"Selector","now":"B","all":["A","B"]}}}`)
			})
			opened := make(chan struct{}, 2)
			mux.HandleFunc(coreapi.PathReopenTun, func(w http.ResponseWriter, r *http.Request) {
				var got coreapi.RuleRevision
				if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&got) != nil || got != rev {
					t.Error("missing revision guard")
				}
				defer func() { opened <- struct{}{} }()
				if opens.Add(1) == 1 && scenario == "lost response" {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				routed.Store(true)
				respond(w, scenario != "failed reopen", "utun9")
			})
			a, l := startupApp(t, mux)
			a.serviceUpdate.Store(true)
			if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.Enabled = true }); err != nil {
				t.Fatal(err)
			}
			a.probeService = func(ctx context.Context, slug string) (service.Status, error) {
				if !available.Load() {
					return service.Status{}, context.DeadlineExceeded
				}
				if scenario == "disable during check" {
					_, _, _ = a.settings.Update(func(s *config.Settings) { s.Tun.Enabled = false })
				}
				s, err := wakeService(ctx, slug)
				if scenario == "wrong key" {
					s.UpdateKey += "other"
				}
				return s, err
			}
			a.probeTun = func(s *coreapi.TunState) (tunObservation, error) {
				if !routed.Load() && scenario == "probe error" {
					return tunObservation{}, errors.New("access denied")
				}
				return tunObservation{up: true, routes: map[netip.Prefix]bool{prefix: routed.Load()}}, nil
			}
			if err := a.core.Start(a.ctx, l); err != nil || a.snapshot().Tun != routed.Load() {
				t.Fatal("incorrect initial state", err, a.snapshot())
			}
			t.Cleanup(func() {
				a.startMu.Lock()
				defer a.startMu.Unlock()
				if a.stopCoreRetry != nil {
					a.stopCoreRetry()
				}
			})
			before := a.core.Client()
			routed.Store(scenario == "wake")
			a.startMu.Lock()
			err := a.recoverLiveTunLocked(before, a.tunEpoch.Load(), scenario == "wake")
			a.startMu.Unlock()
			await := func() {
				t.Helper()
				select {
				case <-opened:
				case <-time.After(7 * time.Second):
					t.Fatal("no reopen after service recovered")
				}
			}
			wantOpens, active := int32(1), true
			switch scenario {
			case "deferred", "lost response":
				if !errors.Is(err, errServiceRestartDeferred) || a.snapshot().Tun || !a.snapshot().Ready || a.snapshot().ConfigError == "" {
					t.Fatal("advertised TUN while service unavailable", err, a.snapshot())
				}
				if scenario == "lost response" {
					await()
					wantOpens++
				}
				available.Store(true)
				await()
			case "wrong key", "disable during check":
				wantOpens, active = 0, false
				if err == nil {
					t.Fatal("stale recovery accepted")
				}
			case "probe error":
				wantOpens = 0
				if !errors.Is(err, errTunProbe) {
					t.Fatal(err)
				}
			case "failed reopen":
				active = false
				if !errors.Is(err, errTunUnavailable) {
					t.Fatal(err)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
			}
			a.startMu.Lock()
			defer a.startMu.Unlock()
			s := a.snapshot()
			if s.Tun != active || !s.Ready || a.core.Client() != before || l.starts.Load() != 1 || applies.Load() != 1 || opens.Load() != wantOpens || (active && s.ConfigError != "") {
				t.Fatalf("starts=%d applies=%d reopens=%d state=%+v", l.starts.Load(), applies.Load(), opens.Load(), s)
			}
			if active && wantOpens > 0 && a.tunState.Device != "utun9" {
				t.Fatal("kept obsolete interface name")
			}
		})
	}
}
