package corehost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	lc "github.com/metacubex/mihomo/listener/config"
	D "github.com/miekg/dns"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestTunSnapshotLeavesMixedAlone(t *testing.T) {
	for _, outage := range []bool{false, true} {
		old := coreapi.ApplyResponse{ID: "current", MixedRepairPort: 7897, MixedPort: 7897, MixedChecked: true}
		if outage {
			old.MixedPort, old.MixedChecked, old.MixedError = 0, false, "repair pending"
		}
		var device string
		// No Mixed methods supplied: even a read or a probe would fail.
		live := liveListeners{tun: func() lc.Tun { return lc.Tun{Enable: true, Device: "tun-new"} }, trust: func(_ context.Context, name string) { device = name }}
		h := &host{receipt: &old}
		next := live.tunSnapshot(t.Context(), old)
		h.recordRepair(&next)
		if device != "tun-new" || next.TunState == nil || next.TunState.Device != device || next.MixedError != old.MixedError || next.MixedPort != old.MixedPort || next.MixedChecked != old.MixedChecked || repairPort(h.receipt) != 7897 || old.TunState != nil {
			t.Fatalf("Mixed or previous receipt changed: %+v -> %+v", old, next)
		}
	}
}

func TestDNSProbeUsesConfiguredFamily(t *testing.T) {
	for _, tc := range []struct {
		addr, bound string
		v4          bool
		want        string
	}{
		{":53", "::", true, "127.0.0.1"}, {":53", "::", false, "::1"},
		{"0.0.0.0:53", "::", true, "127.0.0.1"}, {"[::]:53", "::", true, "::1"},
		{"[::1]:53", "::1", true, "::1"}, {"127.0.0.2:53", "127.0.0.2", true, "127.0.0.2"},
		{"192.0.2.1:53", "192.0.2.1", true, ""},
	} {
		if got := probeHost(tc.addr, net.ParseIP(tc.bound), func() bool { return tc.v4 }); got != tc.want {
			t.Fatalf("%+v got %s", tc, got)
		}
	}
	var watch socketBackoff
	now := time.Now()
	for _, minutes := range []int{1, 2, 4, 5, 5} {
		watch.record(now, net.ErrClosed)
		if watch.until.Sub(now) != time.Duration(minutes)*time.Minute {
			t.Fatal(watch)
		}
	}
	watch.record(now, nil)
	if !watch.until.IsZero() {
		t.Fatal("success did not reset backoff")
	}
	if preflightStatus(fmt.Errorf("wrapped: %w", errDNSProbe)) != 503 || preflightStatus(errDNSBind) != 422 || preflightStatus(&bindConflict{err: net.ErrClosed}) != 409 {
		t.Fatal("self-check classified as port conflict")
	}
}

func TestDNSWildcardRoundTrip(t *testing.T) {
	// Bind dual stack on a short-lived, unprivileged test port. The only
	// questions are local probes, never forwarded to a resolver.
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pc, err := lc.ListenPacket(t.Context(), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	d := dnsListeners{addr: ":0"}
	defer func() { d.closeExcept(dnsListeners{}) }()
	d.tcp, err = startDNS(&D.Server{Addr: d.addr, Listener: ln})
	if err != nil {
		t.Fatal(err)
	}
	d.udp, err = startDNS(&D.Server{Addr: d.addr, PacketConn: dnsPacketConn(pc)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.checkSockets(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.udp.stopped.Store(true)
	if err := d.checkSockets(t.Context()); !errors.Is(err, errDNSProbe) || !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestDNSRepairWithoutApply(t *testing.T) {
	h := &host{life: t.Context()}
	defer func() { h.dns.closeExcept(dnsListeners{}) }()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	d, err := h.dns.prepare(t.Context(), &config.DNS{Enable: true, Listen: addr})
	if err != nil {
		t.Fatal(err)
	}
	// Self-checks must not require a resolver or issue an upstream query.
	if err := d.checkSockets(t.Context()); err != nil {
		d.closeExcept(dnsListeners{})
		t.Fatal(err)
	}
	if err := h.publishDNS(d, dnsReply(D.RcodeNameError)); err != nil {
		t.Fatal(err)
	}
	var watch socketWatch
	now := time.Now()
	for _, network := range []string{"udp", "tcp"} {
		before := h.dns
		lost, healthy := before.udp, before.tcp
		if network == "tcp" {
			lost, healthy = healthy, lost
		}
		if err := lost.server.Shutdown(); err != nil {
			t.Fatal(err)
		}
		until := time.Now().Add(time.Second)
		for lost.alive() && time.Now().Before(until) {
			time.Sleep(time.Millisecond)
		}
		if network == "udp" {
			busy, err := net.ListenPacket("udp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			err = h.checkListeners(t.Context(), &watch, now)
			_ = busy.Close()
			if err == nil || h.dns != before || healthy.checkSocket(t.Context()) != nil {
				t.Fatal("a failed UDP repair displaced the TCP listener")
			}
			watch.suspect = dnsListeners{tcp: healthy}
			if err := h.checkListeners(t.Context(), &watch, now.Add(30*time.Second)); err != nil || h.dns != before || watch.suspect.tcp != nil || watch.suspect.udp != lost {
				t.Fatal("DNS backoff skipped health samples or allowed early rebind", err)
			}
			now = now.Add(time.Minute)
		}
		if err := h.checkListeners(t.Context(), &watch, now); err != nil {
			t.Fatal(err)
		}
		if h.dns == before || h.dns.tcp != healthy && h.dns.udp != healthy {
			t.Fatal("did not repair only the lost transport")
		}
		client := D.Client{Net: network, Timeout: time.Second}
		r, _, err := client.ExchangeContext(t.Context(), new(D.Msg).SetQuestion("local.invalid.", D.TypeA), addr)
		if err != nil || r.Rcode != D.RcodeNameError {
			t.Fatal("lost committed resolver", network, err, r)
		}
	}
	before := h.dns
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := h.checkListeners(ctx, &watch, now); err != nil || h.dns != before {
		t.Fatal("shutdown allowed a new listener")
	}
}

func TestDNSRepairDoesNotBorrowGlobalResolver(t *testing.T) {
	old := resolver.DefaultService
	defer func() { resolver.DefaultService = old }()
	resolver.DefaultService = dnsReply(D.RcodeNameError)
	h := &host{life: t.Context(), dns: dnsListeners{addr: "127.0.0.1:0"}}
	defer func() { h.dns.closeExcept(dnsListeners{}) }()
	var w socketWatch
	now := time.Now()
	if err := h.checkListeners(t.Context(), &w, now); err == nil || h.dnsService != nil || h.dns.tcp != nil || w.dns.delay != time.Minute {
		t.Fatal("borrowed unowned resolver", err)
	}
	if err := h.checkListeners(t.Context(), &w, now.Add(30*time.Second)); err != nil || w.dns.delay != time.Minute {
		t.Fatal("missing sockets cleared repair backoff", err)
	}
	if err := h.checkListeners(t.Context(), &w, now.Add(time.Minute)); err == nil || w.dns.delay != 2*time.Minute {
		t.Fatal("missing resolver did not increase backoff", err)
	}
}

func TestControllerRebindAfterServeExit(t *testing.T) {
	h := &host{life: t.Context()}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := controller{Addr: ln.Addr().String(), Secret: "test"}
	if err := h.updateTCP(cfg, ln); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if h.stopTCP != nil {
			h.stopTCP()
		}
	}()
	done := h.controllerDone
	_ = ln.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit")
	}
	busy, err := net.Listen("tcp4", cfg.Addr)
	if err != nil {
		t.Fatal(err)
	}
	var watch socketWatch
	now := time.Now()
	err = h.checkListeners(t.Context(), &watch, now)
	_ = busy.Close()
	if err == nil || h.controllerAlive() || h.ctrl.Secret != cfg.Secret {
		t.Fatal("lost controller intent on bind failure")
	}
	if err := h.checkListeners(t.Context(), &watch, now.Add(30*time.Second)); err != nil || h.controllerAlive() {
		t.Fatal("controller bypassed backoff", err)
	}
	if err := h.checkListeners(t.Context(), &watch, now.Add(time.Minute)); err != nil || !h.controllerAlive() || h.controllerDone == done {
		t.Fatal("did not recover controller", err)
	}
	conn, err := net.DialTimeout("tcp4", cfg.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}
