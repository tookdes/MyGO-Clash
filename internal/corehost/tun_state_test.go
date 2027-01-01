package corehost

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/config"
	p "github.com/metacubex/mihomo/constant/provider"
	lc "github.com/metacubex/mihomo/listener/config"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestTunExpectationUsesSplitRoutes(t *testing.T) {
	addr := netip.MustParsePrefix("198.18.0.1/30")
	cfg := lc.Tun{Device: "utun3", Inet4Address: []netip.Prefix{addr}, IPRoute2TableIndex: 4321}
	if tunExpectation(cfg) != nil {
		t.Fatal("inactive tun")
	}
	cfg.Enable = true
	want := tunExpectation(cfg)
	if want == nil || len(want.Routes) > 0 || want.Table != 4321 || want.Device != "utun3" || !slices.Equal(want.Addresses, []netip.Addr{addr.Addr()}) {
		t.Fatal(want)
	}
	cfg.AutoRoute = true
	cfg.Inet4RouteAddress = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cfg.RouteExcludeAddress = []netip.Prefix{netip.MustParsePrefix("10.128.0.0/9")}
	want = tunExpectation(cfg)
	if want == nil || !slices.Contains(want.Routes, netip.MustParsePrefix("10.0.0.0/9")) {
		t.Fatal(want)
	}
	for _, r := range want.Routes {
		if r.Contains(netip.MustParseAddr("10.200.1.1")) {
			t.Fatal("required an excluded destination", r)
		}
	}
	cfg.FileDescriptor = 9
	if tunExpectation(cfg) != nil {
		t.Fatal("external device can be reset")
	}
}

func TestRefreshOnlyActiveOwnedTun(t *testing.T) {
	var calls []lc.Tun
	set := func(c lc.Tun) { calls = append(calls, c) }
	conf := lc.Tun{Enable: true, AutoRoute: true, DNSMode: "native", MTU: 1460, RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	refreshListener(conf, false, set)
	refreshListener(lc.Tun{}, true, set)
	refreshListener(lc.Tun{Enable: true, FileDescriptor: 4}, true, set)
	if len(calls) != 0 {
		t.Fatal("enabled an inactive or external interface")
	}
	refreshListener(conf, true, set)
	if len(calls) != 2 || calls[0].Enable || !calls[1].Equal(conf) || calls[1].Device != "" || calls[1].MTU != 1460 || calls[1].DNSMode != "native" {
		t.Fatal("did not close then recreate with original selection and route settings", calls)
	}
}

func TestReopenKeepsRevisionAndMixedRepairTarget(t *testing.T) {
	h := new(host)
	h.recordApply("config", &coreapi.ApplyResponse{
		ID: "live", TunEnabled: new(true), TunState: &coreapi.TunState{Device: "owned"},
		MixedError: "failed", MixedRepairPort: 7897,
	})
	rev := h.receipt.TunState.Revision
	if h.reopenPort(rev) != 7897 {
		t.Fatal("mixed failure invalidated an owned tunnel")
	}
	h.recordApply("next", &coreapi.ApplyResponse{TunEnabled: new(true), MixedRepairPort: 7898})
	if h.reopenPort(rev) != 0 || h.reopenPort(coreapi.RuleRevision{ConfigHash: h.hash, AppliedAt: h.appliedAt}) != 0 {
		t.Fatal("stale or externally supplied tunnel accepted")
	}
}

func TestReopenTunRejectsStaleRevision(t *testing.T) {
	h := &host{hash: "current", appliedAt: time.Now()}
	for _, rev := range []coreapi.RuleRevision{{}, {ConfigHash: "other", AppliedAt: h.appliedAt}, {ConfigHash: h.hash, AppliedAt: h.appliedAt.Add(-time.Second)}} {
		data, _ := json.Marshal(rev)
		w := httptest.NewRecorder()
		h.reopenTun(w, httptest.NewRequest("POST", coreapi.PathReopenTun, bytes.NewReader(data)))
		if w.Code != http.StatusConflict {
			t.Fatal(w.Code)
		}
	}
}

type emptyProxy struct{ p.ProxyProvider }

func (emptyProxy) VehicleType() p.VehicleType { return p.HTTP }
func (emptyProxy) Count() int                 { return 0 }

type ruleCount struct {
	p.RuleProvider
	count int
}

func (ruleCount) VehicleType() p.VehicleType { return p.File }
func (r ruleCount) Count() int               { return r.count }

func TestEmptyProviderWarnings(t *testing.T) {
	cfg := &config.Config{Providers: map[string]p.ProxyProvider{"remote": emptyProxy{}}, RuleProviders: map[string]p.RuleProvider{"missing": ruleCount{}, "cached": ruleCount{count: 1}}}
	got := providerWarnings(cfg)
	if len(got) != 2 || !strings.Contains(got[0], "remote") || !strings.Contains(got[1], "missing") || strings.Contains(got[1], "cached") {
		t.Fatal(got)
	}
}
