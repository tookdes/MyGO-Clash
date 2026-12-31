package app

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// A listener's Enable bit only means it was opened. Inspect the kernel's
// current state without sending traffic or relying on a public test host.
type tunObservation struct {
	up        bool
	addresses map[netip.Addr]bool
	routes    map[netip.Prefix]bool
}

func (o tunObservation) check(want *coreapi.TunState) error {
	if !o.up {
		return fmt.Errorf("TUN interface %s is missing or down", want.Device)
	}
	for _, ip := range want.Addresses {
		if !o.addresses[ip.Unmap()] {
			return fmt.Errorf("TUN interface %s lost address %s", want.Device, ip)
		}
	}
	for _, p := range want.Routes {
		if !o.routes[p.Masked()] {
			return fmt.Errorf("TUN interface %s lost route %s", want.Device, p)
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
