package corehost

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/log"
	D "github.com/miekg/dns"
)

// An explicitly bound UDP socket already has the correct source address.
// Use miekg's generic ReadFrom/WriteTo path there, without depending on
// IP_PKTINFO/ancillary data. Wildcard sockets need the original OOB path
// to reply from the destination IP on multihomed hosts.
func dnsPacketConn(p net.PacketConn) net.PacketConn {
	if a, ok := p.LocalAddr().(*net.UDPAddr); ok && !a.IP.IsUnspecified() {
		return struct{ net.PacketConn }{p}
	}
	return p
}

const probeQuestion = "listener.mygo.invalid."

func dnsProbeName() string { return rand.Text() }

// An endpoint-specific reply proves both transport directions, not just
// that a goroutine started. No upstream resolution, hostnames or secrets.
func (e *dnsEndpoint) answerProbe(w D.ResponseWriter, q *D.Msg) bool {
	if len(q.Question) != 1 || q.Question[0] != (D.Question{Name: probeQuestion, Qtype: D.TypeTXT, Qclass: D.ClassCHAOS}) {
		return false
	}
	r := new(D.Msg).SetReply(q)
	r.Answer = []D.RR{&D.TXT{Hdr: D.RR_Header{Name: probeQuestion, Rrtype: D.TypeTXT, Class: D.ClassCHAOS}, Txt: []string{e.probe}}}
	_ = w.WriteMsg(r)
	return true
}

func (e *dnsEndpoint) checkSocket(ctx context.Context) error {
	if !e.alive() {
		return net.ErrClosed
	}
	var addr net.Addr
	network := "udp"
	if e.server.Listener != nil {
		network, addr = "tcp", e.server.Listener.Addr()
	} else {
		addr = e.server.PacketConn.LocalAddr()
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !(ip.IsLoopback() || ip.IsUnspecified()) {
		// Never dial a LAN address that could have moved to another host.
		return nil
	}
	if ip.IsUnspecified() {
		host = "127.0.0.1"
		if ip.To4() == nil {
			host = "::1"
		}
	}
	q := new(D.Msg).SetQuestion(probeQuestion, D.TypeTXT)
	q.Question[0].Qclass = D.ClassCHAOS
	c := D.Client{Net: network, Timeout: time.Second}
	r, _, err := c.ExchangeContext(ctx, q, net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	if r.Rcode == D.RcodeSuccess && len(r.Answer) == 1 {
		if rr, ok := r.Answer[0].(*D.TXT); ok && len(rr.Txt) == 1 && rr.Txt[0] == e.probe {
			return nil
		}
	}
	return errors.New("unexpected DNS listener reply")
}

func (d dnsListeners) checkSockets(ctx context.Context) error {
	if err := d.udp.checkSocket(ctx); err != nil {
		return fmt.Errorf("DNS UDP self-check at %s: %w", d.addr, err)
	}
	if err := d.tcp.checkSocket(ctx); err != nil {
		return fmt.Errorf("DNS TCP self-check at %s: %w", d.addr, err)
	}
	return nil
}

// Never re-apply a subscription to repair a socket. Sample live endpoints
// outside the commit lock, then fence every action by endpoint identity.
func (h *host) watchSockets(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var suspect dnsListeners
	var failed bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := h.repairSockets(ctx, &suspect)
			if err != nil && !failed && ctx.Err() == nil {
				log.Warnln("[Core] local listener repair: %v", err)
			}
			failed = err != nil
		}
	}
}

func (h *host) repairSockets(ctx context.Context, suspect *dnsListeners) error {
	if !h.applyMu.TryLock() {
		return nil
	}
	var controllerErr error
	if ctx.Err() == nil && h.ctrl.Addr != "" && !h.controllerAlive() {
		controllerErr = h.updateTCP(h.ctrl, nil)
	}
	d := h.dns
	h.applyMu.Unlock()
	if ctx.Err() != nil || d.addr == "" {
		return controllerErr
	}
	var bad dnsListeners
	if d.tcp.checkSocket(ctx) != nil {
		bad.tcp = d.tcp
	}
	if d.udp.checkSocket(ctx) != nil {
		bad.udp = d.udp
	}
	// A single timeout while awake or resuming cannot take down a
	// listener. A stopped server needs no second sample.
	lostTCP := !d.tcp.alive() || bad.tcp != nil && suspect.tcp == bad.tcp
	lostUDP := !d.udp.alive() || bad.udp != nil && suspect.udp == bad.udp
	*suspect = bad
	if (!lostTCP && !lostUDP) || ctx.Err() != nil || !h.applyMu.TryLock() {
		return controllerErr
	}
	defer h.applyMu.Unlock()
	if h.dns != d || ctx.Err() != nil || h.dnsService == nil {
		return controllerErr
	}
	keep := d
	if lostTCP {
		keep.tcp = nil
	}
	if lostUDP {
		keep.udp = nil
	}
	d.closeExcept(keep)
	next, err := keep.prepare(ctx, &config.DNS{Enable: true, Listen: d.addr, ListenRoutingMark: d.mark})
	if err != nil {
		return errors.Join(controllerErr, err)
	}
	if ctx.Err() != nil {
		next.closeExcept(keep)
		return ctx.Err()
	}
	return errors.Join(controllerErr, h.publishDNS(next, h.dnsService))
}
