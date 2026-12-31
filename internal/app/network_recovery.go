package app

import (
	"context"
	"net"
	"strings"
	"time"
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
	for wait := 3 * time.Second; ; wait = min(2*wait, 5*time.Minute) {
		select {
		case <-a.ctx.Done():
			return
		case <-time.After(wait):
		}
		if a.snapshot().TunAvailable || a.svcUpdating.Load() || !a.startMu.TryLock() {
			continue
		}
		if !a.stopping() && a.stopCoreRetry == nil {
			a.serviceForTun(a.ctx)
		}
		a.startMu.Unlock()
	}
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
	for attempt := 0; attempt < 8; attempt++ {
		a.mu.Lock()
		current := !a.quitting && id == a.wakeID && a.wakeTimer != nil
		a.mu.Unlock()
		if !current || a.tunEpoch.Load() != epoch || a.ctx.Err() != nil {
			return false
		}
		if ready() {
			return true
		}
		select {
		case <-a.ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
	return true
}
