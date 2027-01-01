package app

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"go4.org/netipx"
)

// A listener's Enable bit only means it was opened. Inspect the kernel's
// current state without sending traffic or relying on a public test host.
type tunObservation struct {
	up        bool
	addresses map[netip.Addr]bool
	routes    map[netip.Prefix]bool
}

// Loss reports are comparable so confirmation can distinguish the same
// missing prefix twice from two different, still changing snapshots.
type tunLoss string

func (e tunLoss) Error() string { return string(e) }

func (o tunObservation) check(want *coreapi.TunState) error {
	if !o.up {
		return tunLoss(fmt.Sprintf("TUN interface %s is missing or down", want.Device))
	}
	for _, ip := range want.Addresses {
		if !o.addresses[ip.Unmap()] {
			return tunLoss(fmt.Sprintf("TUN interface %s lost address %s", want.Device, ip))
		}
	}
	if len(want.Routes) == 0 {
		return nil
	}
	// The expected union already has all exclusions subtracted. A kernel
	// may coalesce siblings or split a route further, but a default route
	// spanning a hole is not equivalent. Ignore unrelated connected routes.
	var expected, observed netipx.IPSetBuilder
	for _, p := range want.Routes {
		expected.AddPrefix(p)
	}
	ranges, err := expected.IPSet()
	if err != nil {
		return errTunProbe
	}
	for p, present := range o.routes {
		if !present || !p.IsValid() {
			continue
		}
		if ranges.ContainsPrefix(p) {
			observed.AddPrefix(p)
		} else if ranges.OverlapsPrefix(p) {
			return tunLoss(fmt.Sprintf("TUN interface %s route %s covers excluded destinations", want.Device, p))
		}
	}
	covered, err := observed.IPSet()
	if err != nil {
		return errTunProbe
	}
	for _, p := range want.Routes {
		if !covered.ContainsPrefix(p) {
			return tunLoss(fmt.Sprintf("TUN interface %s lost route %s", want.Device, p))
		}
	}
	return nil
}

// Keep an inconclusive OS query distinct from positive evidence of a lost
// route: a permissions error must not cause an endless interface reset.
func observeTun(want *coreapi.TunState) (tunObservation, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return tunObservation{}, err
	}
	for _, device := range interfaces {
		if device.Name != want.Device || device.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := device.Addrs()
		if err != nil {
			return tunObservation{}, err
		}
		o := tunObservation{up: true, addresses: map[netip.Addr]bool{}}
		for _, addr := range addrs {
			if ip, ok := addr.(*net.IPNet); ok {
				if v, ok := netip.AddrFromSlice(ip.IP); ok {
					o.addresses[v.Unmap()] = true
				}
			}
		}
		if len(want.Routes) != 0 {
			o.routes, err = tunRoutes(device.Index, want.Table)
		}
		return o, err
	}
	return tunObservation{}, nil
}
