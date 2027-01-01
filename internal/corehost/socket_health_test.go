package corehost

import (
	"context"
	"net"
	"testing"
	"time"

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
	var suspect dnsListeners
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
			err = h.repairSockets(t.Context(), &suspect)
			_ = busy.Close()
			if err == nil || h.dns != before || healthy.checkSocket(t.Context()) != nil {
				t.Fatal("a failed UDP repair displaced the TCP listener")
			}
		}
		if err := h.repairSockets(t.Context(), &suspect); err != nil {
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
	if err := h.repairSockets(ctx, &suspect); err != nil || h.dns != before {
		t.Fatal("shutdown allowed a new listener")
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
	err = h.repairSockets(t.Context(), new(dnsListeners))
	_ = busy.Close()
	if err == nil || h.controllerAlive() || h.ctrl.Secret != cfg.Secret {
		t.Fatal("lost controller intent on bind failure")
	}
	if err := h.repairSockets(t.Context(), new(dnsListeners)); err != nil || !h.controllerAlive() || h.controllerDone == done {
		t.Fatal("did not recover controller", err)
	}
	conn, err := net.DialTimeout("tcp4", cfg.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}
