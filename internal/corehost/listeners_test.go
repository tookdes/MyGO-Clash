package corehost

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/listener"
	lc "github.com/metacubex/mihomo/listener/config"
	D "github.com/miekg/dns"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestRejectStaleOrUnboundMixedRepair(t *testing.T) {
	for _, tc := range []struct {
		body string
		port int
		code int
	}{{`"previous"`, 7897, 409}, {`""`, 7897, 409}, {`"current"`, 0, 409}, {`"current"`, 65536, 409}, {`{"id":"current","port":8000}`, 7897, 400}} {
		old := &coreapi.ApplyResponse{ID: "current", MixedChecked: true, MixedError: "failed", MixedRepairPort: tc.port}
		h := &host{receipt: old}
		w := httptest.NewRecorder()
		h.repairMixed(w, httptest.NewRequest("POST", coreapi.PathRepairMixed, strings.NewReader(tc.body)))
		if w.Code != tc.code || h.receipt != old {
			t.Fatal("invalid repair touched current receipt", tc, w.Code)
		}
	}
}

func TestDesktopApplyRequiresOwnedTun(t *testing.T) {
	g := new(config.General)
	g.Tun.Enable, g.Tun.FileDescriptor = true, 9
	err := preflightListeners(t.Context(), &config.Config{General: g}, &listener.Ports{})
	if !errors.Is(err, errExternalTunFD) || preflightStatus(err) != 422 {
		t.Fatal("external descriptor accepted or classified as a bind conflict", err)
	}
}

func TestPreflightMixedBindEvenOnLivePort(t *testing.T) {
	g := new(config.General)
	g.MixedPort = 7897
	cfg := &config.Config{General: g}
	live := &listener.Ports{MixedPort: g.MixedPort}
	for _, addr := range []string{"192.0.2.1", "127.0.0.2", "[::1]", "*", "0.0.0.0", "127.0.0.1", "localhost"} {
		g.BindAddress = addr
		g.AllowLan = true
		err := preflightListeners(t.Context(), cfg, live)
		reject := addr == "192.0.2.1" || addr == "127.0.0.2" || addr == "[::1]"
		if (err != nil) != reject || reject && preflightStatus(err) != 422 || g.BindAddress != addr {
			t.Errorf("bind %q: err=%v, resulting address=%q", addr, err, g.BindAddress)
		}
		g.AllowLan = false
		if err := preflightListeners(t.Context(), cfg, live); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyMixedKeepsLiveTunAndTrust(t *testing.T) {
	for _, tc := range []struct {
		port, failures, probes int
		ready                  bool
	}{{7898, 0, 0, false}, {7897, 2, 2, false}, {7897, 1, 2, true}} {
		port := tc.port
		trusted := "previous"
		var probes, cleanups int
		live := liveListeners{
			mixed: func() int { return port },
			probe: func(context.Context, int) error {
				probes++
				if probes <= tc.failures {
					return errors.New("not listening")
				}
				return nil
			},
			setMixed: func(p int) { cleanups++; port = p },
			tun:      func() lc.Tun { return lc.Tun{Enable: true, Device: "tun-test"} },
			trust:    func(_ context.Context, device string) { trusted = device },
		}
		res := live.verify(t.Context(), 7897)
		if probes != tc.probes || res.TunEnabled == nil || !*res.TunEnabled || res.TunState == nil || res.TunState.Device != "tun-test" || trusted != "tun-test" {
			t.Fatal("Mixed failure affected TUN", tc, probes, res, trusted)
		}
		if (res.MixedError == "") != tc.ready || res.MixedChecked != tc.ready || res.MixedRepairPort != 7897 || res.MixedPort != port {
			t.Fatal("incorrect mixed receipt", tc, res)
		}
		if tc.ready && cleanups != 0 || !tc.ready && (cleanups != 1 || port != 0) {
			t.Fatal("incorrect mixed cleanup", tc, cleanups, port)
		}
	}
}

func TestExternalTunDoesNotGrantFirewallTrustOrMeshTakeover(t *testing.T) {
	live := liveListeners{
		mixed:    func() int { return 0 },
		setMixed: func(int) {},
		tun:      func() lc.Tun { return lc.Tun{Enable: true, Device: "external", FileDescriptor: 42} },
		trust: func(_ context.Context, device string) {
			if device != "" {
				t.Fatal("trusted a caller-supplied interface", device)
			}
		},
	}
	r := live.verify(t.Context(), 7897)
	if ts, et := meshReady(&r, true, false); ts || et || r.TunState != nil {
		t.Fatal("an unowned device substituted for a verified listener")
	}
}

func TestCanceledRecheckDoesNotRebindMixed(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	receipt := &coreapi.ApplyResponse{ID: "current", MixedPort: 7897, MixedChecked: true, MixedRepairPort: 7897}
	h := &host{life: t.Context(), receipt: receipt}
	live := liveListeners{
		mixed:    func() int { return 7897 },
		probe:    func(context.Context, int) error { cancel(); return context.Canceled },
		setMixed: func(int) { t.Fatal("cancellation triggered a destructive repair") },
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", coreapi.PathRepairMixed, strings.NewReader(`"current"`)).WithContext(ctx)
	h.repairLive(w, req, live)
	if w.Code != 408 || h.receipt != receipt || h.stage != "" {
		t.Fatal(w.Code, h.receipt, h.stage)
	}
}

func TestMixedRepairFailureRetryAndHealthyReceipt(t *testing.T) {
	for _, tun := range []bool{false, true} {
		for _, initialFailure := range []bool{false, true} {
			h := &host{life: t.Context()}
			manager, _ := sequenceFixture(t, &sequenceProvider{})
			h.sequences.Store(manager)
			port, probes := 7897, 0
			var sets []int
			fail := true
			live := liveListeners{
				mixed: func() int { return port },
				probe: func(_ context.Context, p int) error {
					if p != 7897 || port != p {
						t.Fatal("probed unowned port")
					}
					probes++
					if fail {
						return errors.New("stalled")
					}
					return nil
				},
				setMixed: func(p int) {
					sets = append(sets, p)
					port = p
					if fail {
						port = 0
					}
				},
				tun: func() lc.Tun { return lc.Tun{Enable: tun, Device: "tun-test"} },
				trust: func(_ context.Context, device string) {
					if (device == "tun-test") != tun {
						t.Fatal("wrong trust", device)
					}
				},
			}
			old := &coreapi.ApplyResponse{ID: "current", MixedPort: 7897, MixedChecked: true, TunEnabled: new(tun)} // legacy success
			if initialFailure {
				port = 0
				r := live.verify(t.Context(), 7897)
				r.ID = old.ID
				old = &r
			}
			h.recordApply("sensitive-yaml", old)
			startSequences(manager, old)
			if (manager.cancel != nil) != (tun || !initialFailure) {
				t.Fatal("incorrect initial worker gate")
			}
			at := h.appliedAt
			repair := func(code int) *coreapi.ApplyResponse {
				t.Helper()
				w := httptest.NewRecorder()
				h.repairLive(w, httptest.NewRequest("POST", coreapi.PathRepairMixed, strings.NewReader(`"current"`)), live)
				if w.Code != code {
					t.Fatal(w.Code, w.Body.String())
				}
				w = httptest.NewRecorder()
				h.health(w, httptest.NewRequest("GET", "/mygo/health?apply=current", nil))
				var status coreapi.Health
				if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || strings.Contains(w.Body.String(), "sensitive-yaml") {
					t.Fatal("invalid receipt", err)
				}
				r := status.Receipt
				if r == nil || r.ID != old.ID || r.ConfigHash != old.ConfigHash || !status.AppliedAt.Equal(at) || r.MixedRepairPort != 7897 || r.TunEnabled == nil || *r.TunEnabled != tun {
					t.Fatal("repair lost live revision", status)
				}
				if tun && (r.TunState == nil || !r.TunState.Revision.AppliedAt.Equal(at) || r.TunState.Revision.ConfigHash != r.ConfigHash || manager.cancel == nil) {
					t.Fatal("lost active tunnel or workers")
				}
				return r
			}
			bad := repair(503)
			if bad.MixedError == "" || bad.MixedChecked || bad.MixedPort != 0 || old.MixedChecked == initialFailure {
				t.Fatal("false health or mutated old receipt", bad)
			}
			previous := h.receipt
			sets, probes, fail = nil, 0, false
			port = 7897 // a stale observation must not bypass an owned rebind
			good := repair(204)
			if !slices.Equal(sets, []int{0, 7897}) || probes != 1 || verifiedMixed(good) != 7897 || manager.cancel == nil || previous.MixedError == "" {
				t.Fatal("retry did not restore health and workers", sets, good)
			}
			sets, previous = nil, h.receipt
			repair(204)
			if len(sets) != 0 || probes != 2 || h.receipt == previous {
				t.Fatal("healthy re-check restarted Mixed or failed to refresh receipt")
			}
		}
	}
}

func TestMeshRequiresTakeoverAndProxySharesRequireMixed(t *testing.T) {
	for _, tc := range []struct{ requested, tun, mixed, share, ts, et bool }{
		{true, false, true, false, false, false}, {false, false, false, false, false, false},
		{true, true, false, false, true, true}, {true, true, false, true, false, true},
		{true, true, true, true, true, true}, {false, false, true, true, true, true},
	} {
		r := &coreapi.ApplyResponse{TunEnabled: new(tc.tun), MixedRepairPort: 7897, MixedChecked: true, MixedPort: 7897}
		if tc.tun {
			r.TunState = &coreapi.TunState{Device: "tun-test"}
		}
		if !tc.mixed {
			r.MixedError = "failed"
		}
		if ts, et := meshReady(r, tc.requested, tc.share); ts != tc.ts || et != tc.et {
			t.Fatal(tc, ts, et)
		}
	}
}

// A local fixture only. No system resolver or upstream transport.
type dnsReply int

func (code dnsReply) ServeMsg(_ context.Context, req *D.Msg) (*D.Msg, error) {
	return new(D.Msg).SetRcode(req, int(code)), nil
}

func TestDNSOwnsBothTransportsAndRepairsSameAddress(t *testing.T) {
	h := new(host)
	defer func() { h.dns.closeExcept(dnsListeners{}) }()
	busy, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cfg := &config.DNS{Enable: true, Listen: busy.LocalAddr().String()}
	if _, err := h.dns.prepare(t.Context(), cfg); err == nil || !strings.HasPrefix(err.Error(), "DNS UDP:") {
		t.Fatal("unowned UDP accepted", err)
	}
	_ = busy.Close()
	apply := func(code dnsReply) {
		t.Helper()
		next, err := h.dns.prepare(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.publishDNS(next, code); err != nil {
			t.Fatal(err)
		}
	}
	check := func(network string, code int) {
		t.Helper()
		client := D.Client{Net: network, Timeout: time.Second}
		r, _, err := client.ExchangeContext(t.Context(), new(D.Msg).SetQuestion("local.invalid.", D.TypeA), cfg.Listen)
		if err != nil || r.Rcode != code {
			t.Fatal(network, err, r)
		}
	}
	apply(D.RcodeNameError)
	first := h.dns
	check("udp", D.RcodeNameError)
	check("tcp", D.RcodeNameError)
	apply(D.RcodeSuccess)
	if h.dns != first {
		t.Fatal("healthy sockets were replaced")
	}
	check("udp", D.RcodeSuccess)
	check("tcp", D.RcodeSuccess)
	for _, network := range []string{"tcp", "udp"} {
		old := h.dns
		lost, kept := old.tcp, old.udp
		if network == "udp" {
			lost, kept = kept, lost
		}
		if err := lost.server.Shutdown(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for lost.alive() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if lost.alive() {
			t.Fatal("dead DNS listener still marked live")
		}
		if network == "udp" {
			busy, err := net.ListenPacket("udp4", cfg.Listen)
			if err != nil {
				t.Fatal(err)
			}
			defer busy.Close()
			if _, err := h.dns.prepare(t.Context(), cfg); err == nil || !strings.HasPrefix(err.Error(), "DNS UDP:") {
				t.Fatal("failed half was incorrectly treated as live", err)
			}
			check("tcp", D.RcodeNameError)
			_ = busy.Close()
		}
		apply(D.RcodeNameError)
		if h.dns == old || h.dns.tcp != kept && h.dns.udp != kept {
			t.Fatal("same-address retry did not preserve the working half")
		}
		check("udp", D.RcodeNameError)
		check("tcp", D.RcodeNameError)
	}
	other, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := h.dns.prepare(t.Context(), &config.DNS{Enable: true, Listen: other.Addr().String()}); err == nil || !strings.HasPrefix(err.Error(), "DNS TCP:") {
		t.Fatal("unowned TCP accepted", err)
	}
	check("tcp", D.RcodeNameError)
	check("udp", D.RcodeNameError)
}
