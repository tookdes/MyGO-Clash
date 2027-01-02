package corehost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/listener"
	lc "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/tunnel"
	D "github.com/miekg/dns"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// Only after repeated client-side failures. Re-check in the current core
// before touching the listener. An old probe may race a profile switch.
func (h *host) repairMixed(w mhttp.ResponseWriter, r *mhttp.Request) {
	h.repairLive(w, r, h.liveListeners())
}

// The only input is the apply ID. Neither the bind address nor the repair
// port comes from the caller. Older successful receipts used MixedPort.
func repairPort(res *coreapi.ApplyResponse) int {
	if res == nil {
		return 0
	}
	p := res.MixedRepairPort
	if p == 0 && res.MixedChecked && res.MixedError == "" {
		p = res.MixedPort
	}
	if p <= 0 || p > 65535 {
		return 0
	}
	return p
}

func verifiedMixed(res *coreapi.ApplyResponse) int {
	if res.MixedChecked && res.MixedError == "" && res.MixedPort == repairPort(res) {
		return res.MixedPort
	}
	return 0
}

func (h *host) repairLive(w mhttp.ResponseWriter, r *mhttp.Request, live liveListeners) {
	var id string
	if !readJSON(w, r, &id) {
		return
	}
	if !h.applyMu.TryLock() {
		writeError(w, http.StatusConflict, errors.New("core is busy"))
		return
	}
	defer h.applyMu.Unlock()
	port := repairPort(h.receipt)
	if id == "" || port == 0 || id != h.receipt.ID {
		writeError(w, http.StatusConflict, errors.New("mixed listener has changed"))
		return
	}
	h.setStage("listeners")
	defer h.setStage("")
	var res coreapi.ApplyResponse
	var canceled error
	if err := h.commitListeners(r.Context(), func() {
		// A failed receipt is not evidence that we still own the port.
		// Rebind it ourselves before probing; never bless a foreign SOCKS.
		if verifiedMixed(h.receipt) == port && checkMixed(r.Context(), port, live.mixed(), live.probe) == nil {
			res = live.snapshot(h.life, port, nil)
			return
		}
		if canceled = r.Context().Err(); canceled != nil {
			return
		}
		if canceled = h.life.Err(); canceled != nil {
			return
		}
		live.setMixed(0)
		live.setMixed(port)
		res = live.verify(h.life, port)
	}); err != nil {
		writeError(w, http.StatusRequestTimeout, err)
		return
	}
	if canceled != nil {
		writeError(w, http.StatusRequestTimeout, canceled)
		return
	}
	h.recordRepair(&res)
	if res.MixedError != "" {
		writeError(w, http.StatusServiceUnavailable, errors.New(res.MixedError))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func checkMixed(ctx context.Context, want, actual int, probe func(context.Context, int) error) error {
	if want <= 0 || want > 65535 || actual != want {
		return fmt.Errorf("mixed listener: requested port %d, actual %d", want, actual)
	}
	// Leave room for both the pre- and post-repair checks in the 5s RPC.
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		job, cancel := context.WithTimeout(ctx, time.Second)
		err = probe(job, want)
		cancel()
		if err == nil {
			return nil
		}
	}
	return fmt.Errorf("mixed proxy on port %d failed its local handshake: %w", want, err)
}

// Deliberately no TUN setter: Mixed verification and repair cannot change
// a working tunnel. All operations run under applyMu and executorMu.
type liveListeners struct {
	mixed    func() int
	probe    func(context.Context, int) error
	setMixed func(int)
	tun      func() lc.Tun
	trust    func(context.Context, string)
}

func (h *host) liveListeners() liveListeners {
	return liveListeners{
		mixed:    func() int { return listener.GetPorts().MixedPort },
		probe:    coreapi.ProbeMixed,
		setMixed: func(p int) { listener.ReCreateMixed(p, tunnel.Tunnel) },
		tun:      listener.GetTunConf,
		trust:    h.trust.sync,
	}
}

func (l liveListeners) verify(ctx context.Context, want int) coreapi.ApplyResponse {
	err := checkMixed(ctx, want, l.mixed(), l.probe)
	return l.snapshot(ctx, want, err)
}

func (l liveListeners) snapshot(ctx context.Context, want int, err error) coreapi.ApplyResponse {
	res := coreapi.ApplyResponse{MixedRepairPort: want}
	if err == nil && l.mixed() != want {
		err = errors.New("mixed listener changed during verification")
	}
	if err != nil {
		// UDP bind failure can leave a closed TCP half in GetPorts.
		l.setMixed(0)
		res.MixedError = err.Error()
	} else {
		res.MixedPort, res.MixedChecked = want, true
	}
	return l.tunSnapshot(ctx, res)
}

// TUN recovery must never probe, bless or close Mixed. Carry forward its
// last receipt, including an outstanding repair, until its own check runs.
func (l liveListeners) tunSnapshot(ctx context.Context, res coreapi.ApplyResponse) coreapi.ApplyResponse {
	actual := l.tun()
	res.TunEnabled, res.TunState = &actual.Enable, tunExpectation(actual)
	device := ""
	if actual.Enable && actual.FileDescriptor == 0 {
		device = actual.Device
	}
	l.trust(ctx, device)
	return res
}

// Replace, never mutate, the receipt health readers may still be encoding.
// Both recovery endpoints hold applyMu and have checked the live revision.
func (h *host) recordRepair(res *coreapi.ApplyResponse) {
	old := h.receipt
	res.ID, res.ConfigHash, res.Mode, res.AppliedAt = old.ID, old.ConfigHash, old.Mode, old.AppliedAt
	res.Warnings = append([]string(nil), old.Warnings...)
	if res.TunState != nil {
		res.TunState.Revision = coreapi.RuleRevision{ConfigHash: h.hash, AppliedAt: h.appliedAt}
	}
	startSequences(h.sequences.Load(), res)
	allowTS, allowET := meshReady(res, h.wantTun, h.shareMixed)
	// A listener-only repair cannot restart a suspended node. Carry the
	// request forward even if the first /repair reply was lost.
	res.MeshPaused = old.MeshPaused || h.wantTS && !allowTS || h.wantET && !allowET
	if !allowTS && h.node != nil {
		if err := h.node.Configure(nil); err != nil {
			res.Warnings = append(res.Warnings, "tailscale: "+err.Error())
		}
	}
	if h.etExt != nil {
		h.etExt.SetMixedPort(verifiedMixed(res))
	}
	if !allowET && h.etExt != nil {
		if err := h.bindEasyTier(nil); err != nil {
			res.Warnings = append(res.Warnings, "EasyTier: "+err.Error())
		}
	}
	h.stateMu.Lock()
	h.receipt, h.stage = res, ""
	h.stateMu.Unlock()
}

var errExternalTunFD = errors.New("desktop TUN requires an independently created interface")
var errMixedBind = errors.New("mixed bind address does not support the required 127.0.0.1 listener")

func preflightStatus(err error) int {
	if errors.Is(err, errDNSProbe) {
		return http.StatusServiceUnavailable
	}
	if errors.Is(err, errMixedBind) || errors.Is(err, errDNSBind) || errors.Is(err, errExternalTunFD) {
		return http.StatusUnprocessableEntity
	}
	return http.StatusConflict
}

// Check the sockets that can be checked without first closing a working
// listener. This is not a reservation: always inspect the result as well.
func preflightListeners(ctx context.Context, cfg *config.Config, live *listener.Ports) error {
	g := cfg.General
	// ApplyBase strips external descriptors from profiles and extensions.
	// Enforce that boundary on parsed private IPC requests as well.
	if g.Tun.FileDescriptor != 0 {
		return errExternalTunFD
	}
	host := "127.0.0.1"
	if g.AllowLan {
		host = strings.TrimSpace(g.BindAddress)
		g.BindAddress = host
		// v1.19.36 listener.genAddr uses fmt.Sprintf("%s:%d"), NOT
		// net.JoinHostPort. Brackets belong in the value passed to mihomo,
		// but not in the host we pass to net.JoinHostPort for preflight.
		if host == "::" {
			host, g.BindAddress = "[::]", "[::]"
		}
		if host == "*" {
			host = ""
		}
		// Both the app and the core use 127.0.0.1, not an arbitrary
		// loopback address. Never widen a specific bind to make it pass.
		if g.MixedPort > 0 {
			switch host {
			case "", "0.0.0.0", "127.0.0.1", "localhost", "[::]":
			default:
				return fmt.Errorf("%w: %q", errMixedBind, host)
			}
		}
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	for _, p := range []struct {
		name          string
		port, current int
		udp           bool
	}{
		{"mixed", g.MixedPort, live.MixedPort, true},
		{"HTTP", g.Port, live.Port, false},
		{"SOCKS", g.SocksPort, live.SocksPort, true},
		{"redir", g.RedirPort, live.RedirPort, false},
		{"TProxy", g.TProxyPort, live.TProxyPort, true},
	} {
		if p.port == 0 || p.port == p.current {
			continue
		}
		if err := checkBind(ctx, p.name, net.JoinHostPort(host, strconv.Itoa(p.port)), p.udp); err != nil {
			return err
		}
	}
	return nil
}

func checkBind(ctx context.Context, name, addr string, udp bool) error {
	lc := inbound.NewListenConfig()
	l, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return &bindConflict{network: "tcp", address: addr, err: fmt.Errorf("%s TCP: %w", name, err)}
	}
	_ = l.Close()
	if udp {
		p, err := lc.ListenPacket(ctx, "udp", addr)
		if err != nil {
			return &bindConflict{network: "udp", address: addr, err: fmt.Errorf("%s UDP: %w", name, err)}
		}
		_ = p.Close()
	}
	return nil
}

// mihomo v1.19.36 records DNS.Listen before its asynchronous TCP and UDP
// binds. A failed half then stays missing across every same-address reload.
// Own the sockets, not the resolver: dispatch through mihomo's original
// handlers (including UDP truncation) and switch services atomically.
type dnsListeners struct {
	addr     string
	mark     int
	tcp, udp *dnsEndpoint
}

type dnsEndpoint struct {
	server   *D.Server
	probe    string // unique local echo; never forwarded to the upstream resolver
	writeErr atomic.Pointer[probeWriteError]
	service  atomic.Pointer[dns.Server]
	stopped  atomic.Bool
}

func (e *dnsEndpoint) alive() bool { return e != nil && !e.stopped.Load() }

func (e *dnsEndpoint) ServeDNS(w D.ResponseWriter, r *D.Msg) {
	if e.answerProbe(w, r) {
		return
	}
	s := e.service.Load()
	if s == nil { // reserved, not committed; never serve the previous resolver
		_ = w.WriteMsg(new(D.Msg).SetRcode(r, D.RcodeRefused))
		return
	}
	if e.server.Listener != nil {
		s.TCPHandler().ServeDNS(w, r)
	} else {
		s.UDPHandler().ServeDNS(w, r)
	}
}

func startDNS(s *D.Server) (*dnsEndpoint, error) {
	e := &dnsEndpoint{server: s, probe: dnsProbeName()}
	s.Handler = e
	ready := make(chan error, 1)
	s.NotifyStartedFunc = func() { ready <- nil }
	go func() {
		err := s.ActivateAndServe()
		e.stopped.Store(true)
		if err != nil {
			// ActivateAndServe may fail before it assumes ownership.
			if s.Listener != nil {
				_ = s.Listener.Close()
			} else {
				_ = s.PacketConn.Close()
			}
			ready <- err
		}
	}()
	if err := <-ready; err != nil {
		return nil, err
	}
	return e, nil
}

// A candidate may borrow either healthy half of the previous generation.
// Release only sockets this generation owns, including on canceled commits.
func (d dnsListeners) closeExcept(keep dnsListeners) {
	for _, e := range []*dnsEndpoint{d.tcp, d.udp} {
		if e != nil && e != keep.tcp && e != keep.udp {
			e.service.Store(nil)
			ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			_ = e.server.ShutdownContext(ctx)
			cancel()
		}
	}
}

func (d dnsListeners) prepare(ctx context.Context, cfg *config.DNS) (dnsListeners, error) {
	if cfg == nil || !cfg.Enable || cfg.Listen == "" {
		return dnsListeners{}, nil
	}
	addr := cfg.Listen
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" || port == "0" {
		return dnsListeners{}, fmt.Errorf("%w: %q", errDNSBind, addr)
	}
	next := dnsListeners{addr: addr, mark: cfg.ListenRoutingMark}
	if d.addr == addr && d.mark == next.mark {
		next = d
	}
	lc := inbound.NewListenConfig()
	lc.SetRouteMark(next.mark)
	if !next.tcp.alive() {
		l, err := lc.Listen(ctx, "tcp", addr)
		if err == nil {
			next.tcp, err = startDNS(&D.Server{Addr: addr, Listener: l})
		}
		if err != nil {
			return dnsListeners{}, &bindConflict{network: "tcp", address: addr, mark: next.mark, err: fmt.Errorf("DNS TCP: %w", err)}
		}
	}
	if !next.udp.alive() {
		p, err := lc.ListenPacket(ctx, "udp", addr)
		if err == nil {
			next.udp, err = startDNS(&D.Server{Addr: addr, PacketConn: dnsPacketConn(p)})
		}
		if err != nil {
			next.closeExcept(d)
			return dnsListeners{}, &bindConflict{network: "udp", address: addr, mark: next.mark, err: fmt.Errorf("DNS UDP: %w", err)}
		}
	}
	if err := next.checkSockets(ctx); err != nil {
		next.closeExcept(d)
		return dnsListeners{}, err
	}
	return next, nil
}

func (h *host) publishDNS(next dnsListeners, service resolver.Service) error {
	h.dns.closeExcept(next)
	h.dns = next
	h.dnsService = service
	if next.addr == "" {
		h.dnsService = nil
		return nil
	}
	if service == nil {
		next.closeExcept(dnsListeners{})
		return fmt.Errorf("DNS resolver unavailable at %s", next.addr)
	}
	s := new(dns.Server)
	s.SetService(service)
	for _, e := range []*dnsEndpoint{next.tcp, next.udp} {
		if e.alive() {
			e.service.Store(s)
		}
	}
	if !next.tcp.alive() || !next.udp.alive() {
		return fmt.Errorf("DNS TCP/UDP listener unavailable at %s", next.addr)
	}
	return nil
}

func secondaryWarnings(g *config.General, actual *listener.Ports) []string {
	var warnings []string
	for _, p := range []struct {
		name      string
		want, got int
	}{
		{"HTTP", g.Port, actual.Port}, {"SOCKS", g.SocksPort, actual.SocksPort},
		{"redir", g.RedirPort, actual.RedirPort}, {"TProxy", g.TProxyPort, actual.TProxyPort},
	} {
		if p.want != p.got {
			warnings = append(warnings, fmt.Sprintf("%s listener: requested port %d, actual %d", p.name, p.want, p.got))
		}
	}
	return warnings
}
