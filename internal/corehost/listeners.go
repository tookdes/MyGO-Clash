package corehost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/listener"
	lc "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// Only after repeated client-side failures. Re-check in the current core
// before touching the listener. An old probe may race a profile switch.
func (h *host) repairMixed(w mhttp.ResponseWriter, r *mhttp.Request) {
	var id string
	if !readJSON(w, r, &id) {
		return
	}
	if !h.applyMu.TryLock() {
		writeError(w, http.StatusConflict, errors.New("core is busy"))
		return
	}
	defer h.applyMu.Unlock()
	if id == "" || h.receipt == nil || id != h.receipt.ID || !h.receipt.MixedChecked || h.receipt.MixedError != "" {
		writeError(w, http.StatusConflict, errors.New("mixed listener has changed"))
		return
	}
	port := h.receipt.MixedPort
	if checkMixed(r.Context(), port, listener.GetPorts().MixedPort, coreapi.ProbeMixed) == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h.setStage("listeners")
	defer h.setStage("")
	var res coreapi.ApplyResponse
	if err := h.commitListeners(r.Context(), func() {
		listener.ReCreateMixed(0, tunnel.Tunnel)
		listener.ReCreateMixed(port, tunnel.Tunnel)
		res = h.verifyLive(port)
	}); err != nil {
		writeError(w, http.StatusRequestTimeout, err)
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
	if want <= 0 || actual != want {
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

// Called under applyMu and executorMu immediately after the listener change.
// Never queue rollback against a later revision, even if the caller went away.
func (h *host) verifyLive(want int) coreapi.ApplyResponse {
	return verifyListeners(h.life, want, func() int { return listener.GetPorts().MixedPort }, coreapi.ProbeMixed, func() {
		listener.ReCreateTun(lc.Tun{}, tunnel.Tunnel)
		// Also discard a closed TCP half left behind by a failed UDP bind.
		listener.ReCreateMixed(0, tunnel.Tunnel)
	}, listener.GetTunConf, h.trust.sync)
}

func verifyListeners(ctx context.Context, want int, mixed func() int, probe func(context.Context, int) error,
	rollback func(), tun func() lc.Tun, trust func(context.Context, string),
) coreapi.ApplyResponse {
	port := mixed()
	res := coreapi.ApplyResponse{MixedChecked: want > 0 && want == port}
	if err := checkMixed(ctx, want, port, probe); err != nil {
		res.MixedError = err.Error()
		rollback()
	}
	actual := tun()
	res.MixedPort = mixed()
	res.TunEnabled, res.TunState = &actual.Enable, tunExpectation(actual)
	device := ""
	if actual.Enable && res.MixedError == "" {
		device = actual.Device
	}
	trust(ctx, device)
	return res
}

// Replace, never mutate, the receipt health readers may still be encoding.
// Both recovery endpoints hold applyMu and have checked the live revision.
func (h *host) recordRepair(res *coreapi.ApplyResponse) {
	old := h.receipt
	res.ID, res.ConfigHash, res.Mode = old.ID, old.ConfigHash, old.Mode
	res.Warnings = append([]string(nil), old.Warnings...)
	if res.TunState != nil {
		res.TunState.Revision = coreapi.RuleRevision{ConfigHash: h.hash, AppliedAt: h.appliedAt}
	}
	if res.MixedError != "" && h.node != nil {
		if err := h.node.Configure(nil); err != nil {
			res.Warnings = append(res.Warnings, "tailscale: "+err.Error())
		}
	}
	if (res.MixedError != "" || (old.TunEnabled != nil && *old.TunEnabled && !*res.TunEnabled)) && h.etExt != nil {
		if err := h.bindEasyTier(nil); err != nil {
			res.Warnings = append(res.Warnings, "EasyTier: "+err.Error())
		}
	}
	h.stateMu.Lock()
	h.receipt, h.stage = res, ""
	h.stateMu.Unlock()
}

// Check the sockets that can be checked without first closing a working
// listener. This is not a reservation: always inspect the result as well.
func preflightListeners(ctx context.Context, cfg *config.Config, live *listener.Ports, controller, dns string) error {
	g := cfg.General
	host := "127.0.0.1"
	if g.AllowLan {
		host = g.BindAddress
		if host == "*" {
			host = ""
		}
		// Both the app and the core use 127.0.0.1, not an arbitrary
		// loopback address. Never widen a specific bind to make it pass.
		if g.MixedPort > 0 {
			switch strings.ToLower(host) {
			case "", "0.0.0.0", "127.0.0.1", "localhost", "[::]":
			default:
				return fmt.Errorf("mixed bind address %q does not support the required 127.0.0.1 listener", host)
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
	if cfg.Controller != nil {
		if addr := cfg.Controller.ExternalController; addr != "" && addr != controller {
			if err := checkBind(ctx, "controller", addr, false); err != nil {
				return err
			}
		}
	}
	if d := cfg.DNS; d != nil && d.Enable && d.Listen != "" && d.Listen != dns {
		return checkBind(ctx, "DNS", d.Listen, true)
	}
	return nil
}

func checkBind(ctx context.Context, name, addr string, udp bool) error {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("%s TCP: %w", name, err)
	}
	_ = l.Close()
	if udp {
		p, err := lc.ListenPacket(ctx, "udp", addr)
		if err != nil {
			return fmt.Errorf("%s UDP: %w", name, err)
		}
		_ = p.Close()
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
