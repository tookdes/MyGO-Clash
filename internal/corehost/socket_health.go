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

var errDNSProbe = errors.New("DNS listener self-check failed")

type probeWriteError struct {
	id  uint16
	err error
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
	if err := w.WriteMsg(r); err != nil {
		e.writeErr.Store(&probeWriteError{id: q.Id, err: err})
	}
	return true
}

// A wildcard :port often has an IPv6 LocalAddr even when the intended
// client is IPv4. Do not let a working ::1 hide a missing IPv4 listener,
// or require ::1 on an IPv4-only desktop. Explicit [::] is different.
func probeHost(configured string, bound net.IP, hasIPv4 func() bool) string {
	if !bound.IsUnspecified() {
		if bound.IsLoopback() {
			return bound.String()
		}
		return "" // never send a probe to an address that may have moved
	}
	host, _, _ := net.SplitHostPort(configured)
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil || host == "" && bound.To4() == nil && !hasIPv4() {
		return "::1"
	}
	return "127.0.0.1"
}

func hasIPv4Loopback() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	} // unknown is not evidence of IPv6-only
	for _, addr := range addrs {
		if ip, ok := addr.(*net.IPNet); ok && ip.IP.IsLoopback() && ip.IP.To4() != nil {
			return true
		}
	}
	return false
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
	host = probeHost(e.server.Addr, net.ParseIP(host), hasIPv4Loopback)
	if host == "" {
		return nil
	}
	q := new(D.Msg).SetQuestion(probeQuestion, D.TypeTXT)
	q.Question[0].Qclass = D.ClassCHAOS
	c := D.Client{Net: network, Timeout: time.Second}
	e.writeErr.Store(nil)
	r, _, err := c.ExchangeContext(ctx, q, net.JoinHostPort(host, port))
	if err != nil {
		if failed := e.writeErr.Load(); failed != nil && failed.id == q.Id {
			return fmt.Errorf("write probe reply: %w", failed.err)
		}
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
		return fmt.Errorf("%w (UDP at %s): %w", errDNSProbe, d.addr, err)
	}
	if err := d.tcp.checkSocket(ctx); err != nil {
		return fmt.Errorf("%w (TCP at %s): %w", errDNSProbe, d.addr, err)
	}
	return nil
}

type socketBackoff struct {
	until time.Time
	delay time.Duration
}

func (b *socketBackoff) record(now time.Time, err error) {
	if err == nil {
		*b = socketBackoff{}
		return
	}
	b.delay = min(5*time.Minute, max(time.Minute, b.delay*2))
	b.until = now.Add(b.delay)
}

// Back off failed rebinds independently. Never suspend health checks for
// another listener, and never carry backoff into a different generation.
type socketWatch struct {
	suspect, generation dnsListeners
	dns, controller     socketBackoff
	controllerDone      <-chan struct{}
	controllerAddr      string
}

// Never re-apply a subscription to repair a socket. Sample live endpoints
// outside the commit lock, then fence every action by endpoint identity.
func (h *host) watchSockets(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var watch socketWatch
	var failed bool
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			err := h.checkListeners(ctx, &watch, now)
			if err != nil && !failed && ctx.Err() == nil {
				log.Warnln("[Core] local listener repair: %v", err)
			}
			failed = err != nil
		}
	}
}

func (h *host) checkListeners(ctx context.Context, watch *socketWatch, now time.Time) error {
	if !h.applyMu.TryLock() {
		return nil
	}
	var controllerErr error
	if watch.controllerAddr != h.ctrl.Addr || watch.controllerDone != h.controllerDone {
		watch.controller = socketBackoff{}
	}
	if ctx.Err() == nil && h.ctrl.Addr != "" && !h.controllerAlive() && !now.Before(watch.controller.until) {
		controllerErr = h.updateTCP(h.ctrl, nil)
		watch.controller.record(now, controllerErr)
	}
	watch.controllerAddr, watch.controllerDone = h.ctrl.Addr, h.controllerDone
	d := h.dns
	if watch.generation != d {
		watch.generation, watch.suspect, watch.dns = d, dnsListeners{}, socketBackoff{}
	}
	h.applyMu.Unlock()
	if ctx.Err() != nil || d.addr == "" {
		return controllerErr
	}
	suspect := &watch.suspect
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
	// Throttle rebinds only. A failure of the other transport must still
	// be sampled during backoff, and a recovered pair clears the penalty.
	if !lostTCP && !lostUDP && bad.tcp == nil && bad.udp == nil && ctx.Err() == nil {
		watch.dns = socketBackoff{}
	}
	if now.Before(watch.dns.until) || (!lostTCP && !lostUDP) || ctx.Err() != nil || !h.applyMu.TryLock() {
		return controllerErr
	}
	defer h.applyMu.Unlock()
	if h.dns != d || ctx.Err() != nil {
		return controllerErr
	}
	service := h.dnsService
	if service == nil {
		// Only the synchronous executor commit can attach its own resolver.
		// A later global variable is not proof of ownership.
		err := fmt.Errorf("DNS resolver unavailable at %s", d.addr)
		watch.dns.record(now, err)
		return errors.Join(controllerErr, err)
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
		watch.dns.record(now, err)
		return errors.Join(controllerErr, err)
	}
	if ctx.Err() != nil {
		next.closeExcept(keep)
		return ctx.Err()
	}
	err = h.publishDNS(next, service)
	watch.dns.record(now, err)
	return errors.Join(controllerErr, err)
}
