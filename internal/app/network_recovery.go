package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// A negative startup probe is not a durable fact. Always recheck a negative
// result before refusing an automatic switch or offering installation.
func (a *App) serviceForTun(ctx context.Context) ServiceState {
	s := a.snapshot().Service
	if s.Usable() || !serviceSupported() || (a.slug == "" && a.probeService == nil) {
		return s
	}
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return a.checkService(probe)
}

// A helper that starts late should not require a GUI restart. A positive
// check updates availability only; never restart a working proxy just to
// move it to a service. Explicit TUN recovery owns its own retry loop.
func (a *App) watchServiceAvailability() {
	if !serviceSupported() {
		return
	}
	wait := 3 * time.Second
	a.afterRuntime(workService, wait, func(j *runtimeJob) {
		if !a.snapshot().TunAvailable && !a.svcUpdating.Load() && a.startMu.TryLock() {
			if j.current() && !a.stopping() && a.stopCoreRetry == nil {
				a.serviceForTun(a.ctx)
			}
			a.startMu.Unlock()
		}
		wait = min(2*wait, 5*time.Minute)
		j.again(wait)
	})
}

// On macOS sing-tun publishes a temporary catch-all resolver. configd may
// lose it across sleep without losing the utun routes. Read only on resume,
// and only when the applied configuration actually requested native DNS.
func (a *App) checkWakeDNS(session context.Context, want *coreapi.TunState) error {
	if runtime.GOOS != "darwin" || a.probeTun != nil || len(want.Addresses) == 0 {
		return nil
	}
	rt := a.runtimeConfig()
	if rt == nil || rt.Core.Map("tun").String("dns-mode") != "native" {
		return nil
	}
	ctx, cancel := context.WithTimeout(session, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output()
	if err != nil {
		return errTunProbe
	}
	return checkTunResolvers(string(out), want.Addresses)
}

var errTunDNS = errors.New("TUN system DNS resolver is missing")

// sing-tun chooses the next address on a usable TUN subnet. We don't know
// the prefix lengths here, so don't require both families. A scoped-only
// entry is not a catch-all, and unrecognised output isn't proof of loss.
func checkTunResolvers(report string, addresses []netip.Addr) error {
	report = strings.ReplaceAll(report, "\r\n", "\n")
	if len(addresses) == 0 {
		return errTunProbe
	}
	if strings.TrimSpace(report) == "No DNS configuration available" {
		return errTunDNS
	}
	global, _, scoped := strings.Cut(report, "DNS configuration (for scoped queries)")
	if !strings.HasPrefix(strings.TrimLeft(global, " \n\t"), "DNS configuration\n") {
		return errTunProbe
	}
	seen, resolver := false, false
	for line := range strings.Lines(global) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "resolver #") {
			resolver = true
		}
		if !strings.HasPrefix(line, "nameserver[") {
			if strings.HasPrefix(line, "nameserver") {
				return errTunProbe
			}
			continue
		}
		_, raw, ok := strings.Cut(line, ":")
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if !ok || err != nil {
			return errTunProbe
		}
		seen = true
		for _, addr := range addresses {
			if addr.Next() == ip.WithZone("") {
				return nil
			}
		}
	}
	// Only an explicit empty answer, or a complete global section
	// followed by the scoped section, is conclusive without an address.
	if !seen && !(scoped && (resolver || strings.TrimSpace(global) == "DNS configuration")) {
		return errTunProbe
	}
	return errTunDNS
}

// During resume DHCP often trails the resume event. No DNS or remote
// connectivity checks: just wait for an UP, non-tunnel, addressed NIC.
// An enumeration failure is inconclusive, not evidence of disconnection.
func uplinkReady() bool {
	ifs, err := net.Interfaces()
	if err != nil {
		return true
	}
	for _, nic := range ifs {
		if nic.Flags&net.FlagUp == 0 || nic.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		name := strings.ToLower(nic.Name)
		if strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "tailscale") || strings.HasPrefix(name, "easytier") || strings.HasPrefix(name, "mygo") {
			continue
		}
		addrs, err := nic.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ip, ok := addr.(*net.IPNet); ok && ip.IP.IsGlobalUnicast() {
				return true
			}
		}
	}
	return false
}

// Never hold startMu across this wait. A later wake, user switch or quit
// supersedes the old timer. Bound the grace period for unusual topologies
// (e.g. PPP-only links), then fall back to the normal recovery checks.
func (a *App) awaitWakeLink(id, epoch uint64, ready func() bool) bool {
	current := func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return !a.quitting && id == a.wakeID && a.wakeTimer != nil && a.tunEpoch.Load() == epoch && a.ctx.Err() == nil
	}
	for attempt := 0; attempt < 8; attempt++ {
		if !current() {
			return false
		}
		if ready() {
			return current()
		}
		select {
		case <-a.ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
	return current()
}
