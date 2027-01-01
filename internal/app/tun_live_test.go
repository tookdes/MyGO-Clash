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
	"testing/synctest"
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

func TestTunRouteEquivalence(t *testing.T) {
	p := netip.MustParsePrefix
	for _, tc := range []struct {
		name string
		want []netip.Prefix
		got  []netip.Prefix
		ok   bool
	}{
		{"merge siblings", []netip.Prefix{p("0.0.0.0/1"), p("128.0.0.0/1")}, []netip.Prefix{p("0.0.0.0/0")}, true},
		{"split unevenly", []netip.Prefix{p("10.0.0.0/8")}, []netip.Prefix{p("10.0.0.0/9"), p("10.128.0.0/10"), p("10.192.0.0/10"), p("192.0.2.3/32")}, true},
		{"hole", []netip.Prefix{p("10.0.0.0/8")}, []netip.Prefix{p("10.0.0.0/9"), p("10.192.0.0/10")}, false},
		{"crosses exclusion", []netip.Prefix{p("10.0.0.0/9"), p("10.192.0.0/10")}, []netip.Prefix{p("10.0.0.0/8")}, false},
		{"broad plus exact", []netip.Prefix{p("10.0.0.0/9")}, []netip.Prefix{p("10.0.0.0/9"), p("0.0.0.0/0")}, false},
		{"IPv6 split", []netip.Prefix{p("::/0")}, []netip.Prefix{p("::/1"), p("8000::/1")}, true},
		{"IPv6 host gap", []netip.Prefix{p("2001:db8::/126")}, []netip.Prefix{p("2001:db8::/127"), p("2001:db8::3/128")}, false},
		{"IPv6 missing", []netip.Prefix{p("0.0.0.0/0"), p("::/0")}, []netip.Prefix{p("0.0.0.0/1"), p("128.0.0.0/1")}, false},
		{"IPv6 exclusion", []netip.Prefix{p("2001:db8::/64")}, []netip.Prefix{p("::/0")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := tunObservation{up: true, routes: map[netip.Prefix]bool{}}
			for _, r := range tc.got {
				o.routes[r] = true
			}
			want := &coreapi.TunState{Device: "utun3", Routes: tc.want}
			if err := o.check(want); (err == nil) != tc.ok {
				t.Fatalf("expected %v, observed %v: %v", tc.want, tc.got, err)
			}
		})
	}
}

func TestTunLossConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &App{ctx: t.Context()}
		ip := netip.MustParseAddr("fd00::1")
		want := &coreapi.TunState{Device: "utun9", Addresses: []netip.Addr{ip}}
		missing := tunObservation{up: true}.check(want)
		if missing == nil || errors.Is(missing, errTunProbe) {
			t.Fatal("missing IPv6 address was not detected")
		}
		for _, tc := range []struct{ first, second, want error }{
			{missing, nil, nil},
			{missing, tunObservation{up: true}.check(want), missing},
			{missing, errTunProbe, errTunProbe},
			{missing, tunObservation{}.check(want), errTunProbe},
			{errTunDNS, nil, nil},
			{errTunDNS, errTunDNS, errTunDNS},
		} {
			calls := 0
			got := a.confirmTun(t.Context(), func() error {
				calls++
				if calls == 1 {
					return tc.first
				}
				return tc.second
			})
			if calls != 2 || !errors.Is(got, tc.want) {
				t.Errorf("%v, %v: got %v in %d calls", tc.first, tc.second, got, calls)
			}
		}
	})
}

func TestWakeTunResolvers(t *testing.T) {
	addresses := []netip.Addr{netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("fd00::1")}
	for _, tc := range []struct {
		data string
		want error
	}{
		{"nameserver[0] : 198.18.0.2", nil},
		{"nameserver[0] : fd00::2", nil},
		{"nameserver[0] : 198.18.0.20", errTunDNS},
		{"nameserver[0] : 192.0.2.1\nDNS configuration (for scoped queries)\nnameserver[0] : fd00::2", errTunDNS},
		{"nameserver[0] : <unknown>", errTunProbe},
		{"No DNS configuration available", errTunProbe},
		{"flags : Request A records\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 198.18.0.2", errTunDNS},
		{"nameserver(?) : unknown\nDNS configuration (for scoped queries)", errTunProbe},
	} {
		if err := checkTunResolvers("DNS configuration\n\nresolver #1\n  "+tc.data+"\n", addresses); !errors.Is(err, tc.want) {
			t.Errorf("%q: got %v, want %v", tc.data, err, tc.want)
		}
	}
	for _, report := range []string{"No DNS configuration available\n", "DNS configuration\r\n\r\nDNS configuration (for scoped queries)\r\n"} {
		if !errors.Is(checkTunResolvers(report, addresses), errTunDNS) || !errors.Is(checkTunResolvers(report, nil), errTunProbe) {
			t.Fatalf("expected confirmed loss only for a known TUN: %q", report)
		}
	}
}

func TestLiveTunRecovery(t *testing.T) {
	for _, scenario := range []string{
		"wake", "wake transient", "wake denied", "wake lost", "route gone", "wrong key", "probe error",
		"disable during check", "deferred", "failed reopen", "lost response", "initial route missing",
		"recovered during preflight", "revision changed", "IPv6 dropped", "epoch changed", "mixed failed",
		"slow retry", "slow passive",
	} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			var opens, applies, probes, serviceCalls atomic.Int32
			var available, routed atomic.Bool
			available.Store(scenario != "deferred")
			routed.Store(scenario != "initial route missing")
			rev := coreapi.RuleRevision{ConfigHash: "test", AppliedAt: time.Now().UTC()}
			prefix := netip.MustParsePrefix("128.0.0.0/1")
			v6 := netip.MustParsePrefix("8000::/1")
			var receipt atomic.Value
			respond := func(w http.ResponseWriter, enabled bool, name string) {
				res := coreapi.ApplyResponse{MixedPort: 7897, TunEnabled: &enabled}
				if scenario == "mixed failed" {
					res.MixedRepairPort, res.ID = 7897, receipt.Load().(string)
					if name == "utun9" {
						res.MixedPort, res.MixedError = 0, "handshake failed"
					}
				}
				if enabled {
					res.TunState = &coreapi.TunState{Revision: rev, Device: name, Routes: []netip.Prefix{prefix}}
					if scenario == "IPv6 dropped" && name != "utun9" {
						res.TunState.Routes = append(res.TunState.Routes, v6)
					}
					if scenario == "revision changed" && name == "utun9" {
						res.TunState.Revision.AppliedAt = rev.AppliedAt.Add(time.Second)
					}
				}
				_ = json.NewEncoder(w).Encode(res)
			}
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `{"pid":42,"features":1,"privileged":true}`)
			})
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				var req coreapi.ApplyRequest
				if json.NewDecoder(r.Body).Decode(&req) != nil || req.ID == "" {
					t.Error("missing apply identity")
				}
				receipt.Store(req.ID)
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
				if scenario != "slow retry" {
					routed.Store(true)
				}
				respond(w, scenario != "failed reopen", "utun9")
			})
			a, l := startupApp(t, mux)
			a.serviceUpdate.Store(true)
			if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.Enabled = true }); err != nil {
				t.Fatal(err)
			}
			a.probeService = func(ctx context.Context, slug string) (service.Status, error) {
				serviceCalls.Add(1)
				if scenario == "recovered during preflight" {
					routed.Store(true)
				}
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
				if probes.Add(1) == 3 {
					switch scenario {
					case "wake transient":
						routed.Store(true)
					case "epoch changed":
						a.tunEpoch.Add(1)
					case "wake denied":
						return tunObservation{}, errors.New("access denied")
					}
				}
				if !routed.Load() && scenario == "probe error" {
					return tunObservation{}, errors.New("access denied")
				}
				return tunObservation{up: true, routes: map[netip.Prefix]bool{prefix: routed.Load(), v6: true}}, nil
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
				a.applyMu.Lock()
				if a.mixedRetry != nil {
					a.mixedRetry.timer.Stop()
				}
				a.applyMu.Unlock()
			})
			before := a.core.Client()
			routed.Store(scenario == "wake")
			a.startMu.Lock()
			if strings.HasPrefix(scenario, "slow ") {
				defer a.startMu.Unlock()
				a.publishTunCheck(before, errTunUnavailable)
				session, _ := a.core.Checks()
				now, epoch := time.Now(), a.tunEpoch.Load()
				next := now.Add(tunSlowRetry)
				for i := 1; i <= 2; i++ {
					next = a.pollTunLocked(session, before, epoch, now.Add(time.Duration(i)*30*time.Second), next)
				}
				if opens.Load() != 0 || serviceCalls.Load() != 0 || a.snapshot().Tun {
					t.Fatal("disruptive retry during cooldown")
				}
				if scenario == "slow passive" {
					routed.Store(true)
					a.pollTunLocked(session, before, epoch, now.Add(90*time.Second), next)
					if !a.snapshot().Tun || opens.Load() != 0 || serviceCalls.Load() != 0 {
						t.Fatal("missed passive recovery")
					}
					return
				}
				next = a.pollTunLocked(session, before, epoch, next, next)
				a.pollTunLocked(session, before, epoch, now.Add(tunSlowRetry+30*time.Second), next)
				if opens.Load() != 1 || a.snapshot().Tun || applies.Load() != 1 || l.starts.Load() != 1 {
					t.Fatal("incorrect slow repair cadence", opens.Load())
				}
				a.tunEpoch.Add(1)
				a.pollTunLocked(session, before, epoch, next, next)
				if opens.Load() != 1 {
					t.Fatal("revived superseded intent")
				}
				return
			}
			err := a.recoverLiveTunLocked(before, a.tunEpoch.Load(), strings.HasPrefix(scenario, "wake"))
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
			case "wake", "wake transient", "recovered during preflight":
				wantOpens = 0
				if err != nil || scenario != "recovered during preflight" && serviceCalls.Load() != 0 {
					t.Fatal("healthy listener disturbed", err, serviceCalls.Load())
				}
			case "epoch changed", "revision changed", "IPv6 dropped":
				if !errors.Is(err, context.Canceled) {
					t.Fatal("stale listener recovery", err)
				}
				if scenario == "epoch changed" {
					wantOpens = 0
				} else {
					active = false
				}
			case "mixed failed":
				a.publishTunCheck(before, nil)
				if s := a.snapshot(); err == nil || !s.Ready || !s.Tun || s.MixedPort != 0 || s.ConfigError != "handshake failed" || a.core.Client() != before || opens.Load() != 1 {
					t.Fatal("mixed failure revoked TUN or was masked", err, s)
				}
				return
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
			case "probe error", "wake denied":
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
