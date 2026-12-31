package corehost

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/listener"
	lc "github.com/metacubex/mihomo/listener/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestRejectStaleOrFailedMixedRepair(t *testing.T) {
	for _, tc := range []struct{ id, failure string }{{"previous", ""}, {"current", "failed"}} {
		old := &coreapi.ApplyResponse{ID: "current", MixedChecked: true, MixedError: tc.failure}
		h := &host{receipt: old}
		w := httptest.NewRecorder()
		h.repairMixed(w, httptest.NewRequest("POST", coreapi.PathRepairMixed, strings.NewReader(`"`+tc.id+`"`)))
		if w.Code != 409 || h.receipt != old {
			t.Fatal("stale repair touched current receipt")
		}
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
		err := preflightListeners(t.Context(), cfg, live, "", "")
		reject := addr == "192.0.2.1" || addr == "127.0.0.2" || addr == "[::1]"
		if (err != nil) != reject || g.BindAddress != addr {
			t.Errorf("bind %q: err=%v, resulting address=%q", addr, err, g.BindAddress)
		}
		g.AllowLan = false
		if err := preflightListeners(t.Context(), cfg, live, "", ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyMixedBeforeTrustAndPublishRollback(t *testing.T) {
	for _, tc := range []struct {
		port, failures, probes int
		ready                  bool
	}{{7898, 0, 0, false}, {7897, 2, 2, false}, {7897, 1, 2, true}} {
		port := tc.port
		active := lc.Tun{Enable: true, Device: "tun-test"}
		trusted := "previous"
		var probes, rollbacks int
		probe := func(context.Context, int) error {
			probes++
			if probes <= tc.failures {
				return errors.New("not listening")
			}
			return nil
		}
		res := verifyListeners(t.Context(), 7897, func() int { return port }, probe, func() {
			rollbacks++
			active, port = lc.Tun{}, 0
		}, func() lc.Tun { return active }, func(_ context.Context, device string) { trusted = device })
		if probes != tc.probes || res.TunEnabled == nil || *res.TunEnabled != tc.ready || (res.MixedError == "") != tc.ready {
			t.Fatal(tc, probes, res)
		}
		if tc.ready {
			if rollbacks != 0 || trusted != "tun-test" || res.TunState == nil || !res.MixedChecked {
				t.Fatal("transient failure tore down a working listener", res)
			}
			continue
		}
		if rollbacks != 1 || trusted != "" || res.TunState != nil || res.MixedPort != 0 {
			t.Fatal("rollback not reflected in actual listener state", res)
		}
		old := &coreapi.ApplyResponse{ID: "live", MixedPort: 7897, TunEnabled: new(true)}
		h := new(host)
		h.recordApply("config", old)
		at := h.appliedAt
		h.recordRepair(&res)
		if h.receipt.MixedError == "" || h.receipt.ID != old.ID || h.receipt.ConfigHash != old.ConfigHash || h.appliedAt != at || old.MixedPort != 7897 || !*old.TunEnabled {
			t.Fatal("repair lost revision or mutated published receipt")
		}
	}
}

func TestMeshStartsAfterRequestedListeners(t *testing.T) {
	g := new(config.General)
	g.MixedPort = 7897
	g.Tun.Enable = true
	if !mixedReady(g, 7897) || mixedReady(g, 0) || mixedReady(g, 7898) {
		t.Fatal("mixed listener eligibility must not depend on TUN")
	}
	if listenersReady(g, 7897, false) || listenersReady(g, 0, true) || listenersReady(g, 7898, true) {
		t.Fatal("started a second tunnel before Clash listeners were ready")
	}
	if !listenersReady(g, 7897, true) {
		t.Fatal("both listeners are ready")
	}
	g.Tun.Enable = false
	if !listenersReady(g, 7897, false) {
		t.Fatal("EasyTier must not require or enable Clash TUN")
	}
}
