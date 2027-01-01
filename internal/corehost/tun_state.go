package corehost

import (
	"errors"
	"net/http"
	"net/netip"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/mihomo/listener"
	lc "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/tunnel"
	tun "github.com/metacubex/sing-tun"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// Use sing-tun's platform-specific split routes and subtract the user's
// exclusions. Checking only 0/0 would reject healthy split tunnels.
func tunExpectation(c lc.Tun) *coreapi.TunState {
	if !c.Enable || c.FileDescriptor != 0 || c.Device == "" {
		return nil // an externally supplied fd is not ours to reopen
	}
	s := &coreapi.TunState{Device: c.Device, Table: c.IPRoute2TableIndex}
	if s.Table == 0 {
		s.Table = tun.DefaultIPRoute2TableIndex
	}
	for _, addresses := range [][]netip.Prefix{c.Inet4Address, c.Inet6Address} {
		for _, p := range addresses {
			s.Addresses = append(s.Addresses, p.Addr())
		}
	}
	if !c.AutoRoute {
		return s
	}
	o := tun.Options{AutoRoute: true, Inet4Address: c.Inet4Address, Inet6Address: c.Inet6Address}
	split := func(v4, v6 *[]netip.Prefix, groups ...[]netip.Prefix) {
		for _, group := range groups {
			for _, p := range group {
				if p.Addr().Is4() {
					*v4 = append(*v4, p)
				} else {
					*v6 = append(*v6, p)
				}
			}
		}
	}
	split(&o.Inet4RouteAddress, &o.Inet6RouteAddress, c.RouteAddress, c.Inet4RouteAddress, c.Inet6RouteAddress)
	split(&o.Inet4RouteExcludeAddress, &o.Inet6RouteExcludeAddress, c.RouteExcludeAddress, c.Inet4RouteExcludeAddress, c.Inet6RouteExcludeAddress)
	routes, err := o.BuildAutoRouteRanges(false)
	if err != nil {
		return nil
	}
	s.Routes = routes
	return s
}

// Re-applying identical settings runs only OnReload. Close just this
// listener first; the original input keeps automatic name selection intact.
func refreshListener(conf lc.Tun, active bool, set func(lc.Tun)) {
	if !active || !conf.Enable || conf.FileDescriptor != 0 {
		return
	}
	set(lc.Tun{})
	set(conf)
}

// A Mixed outage does not invalidate the revision of an owned tunnel.
func (h *host) reopenPort(rev coreapi.RuleRevision) int {
	if rev.ConfigHash == "" || rev.ConfigHash != h.hash || rev.AppliedAt.IsZero() || !rev.AppliedAt.Equal(h.appliedAt) {
		return 0
	}
	if h.receipt == nil || h.receipt.TunEnabled == nil || !*h.receipt.TunEnabled || h.receipt.TunState == nil {
		return 0
	}
	return repairPort(h.receipt)
}

// Only a private, revision-bound request can refresh an already enabled
// listener. Never accept a device name, routes or an enable switch here.
func (h *host) reopenTun(w mhttp.ResponseWriter, r *mhttp.Request) {
	var rev coreapi.RuleRevision
	if !readJSON(w, r, &rev) {
		return
	}
	h.applyMu.Lock()
	defer h.applyMu.Unlock()
	port := h.reopenPort(rev)
	if port == 0 {
		writeError(w, http.StatusConflict, errors.New("TUN configuration changed"))
		return
	}
	h.setStage("listeners")
	defer h.setStage("")
	var res coreapi.ApplyResponse
	err := h.commitListeners(r.Context(), func() {
		// LastTunConf preserves automatic interface selection. GetTunConf
		// has the resolved name, which may be taken by another VPN by now.
		refreshListener(listener.LastTunConf, listener.GetTunConf().Enable, func(conf lc.Tun) {
			listener.ReCreateTun(conf, tunnel.Tunnel)
		})
		res = h.liveListeners().verify(h.life, port)
	})
	if err != nil {
		writeError(w, http.StatusRequestTimeout, err)
		return
	}
	h.recordRepair(&res)
	writeJSON(w, http.StatusOK, res)
}
