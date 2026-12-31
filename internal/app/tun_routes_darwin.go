package app

import (
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

func tunRoutes(index, _ int) (map[netip.Prefix]bool, error) {
	out := map[netip.Prefix]bool{}
	for _, family := range []int{syscall.AF_INET, syscall.AF_INET6} {
		raw, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
		if err != nil {
			return nil, err
		}
		messages, err := route.ParseRIB(route.RIBTypeRoute, raw)
		if err != nil {
			return nil, err
		}
		for _, msg := range messages {
			r, ok := msg.(*route.RouteMessage)
			if !ok || r.Index != index || r.Flags&syscall.RTF_UP == 0 || r.Flags&(syscall.RTF_REJECT|syscall.RTF_BLACKHOLE) != 0 || len(r.Addrs) <= syscall.RTAX_NETMASK {
				continue
			}
			var addr netip.Addr
			switch dst := r.Addrs[syscall.RTAX_DST].(type) {
			case *route.Inet4Addr:
				addr = netip.AddrFrom4(dst.IP)
			case *route.Inet6Addr:
				addr = netip.AddrFrom16(dst.IP)
			default:
				continue
			}
			bits := 0
			if r.Flags&syscall.RTF_HOST != 0 {
				bits = addr.BitLen()
			} else {
				switch mask := r.Addrs[syscall.RTAX_NETMASK].(type) {
				case *route.Inet4Addr:
					bits, _ = net.IPMask(mask.IP[:]).Size()
				case *route.Inet6Addr:
					bits, _ = net.IPMask(mask.IP[:]).Size()
				}
			}
			out[netip.PrefixFrom(addr, bits).Masked()] = true
		}
	}
	return out, nil
}
