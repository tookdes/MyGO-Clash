package app

import (
	"errors"
	"net/netip"

	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

// sing-tun puts its automatic routes in a policy table, not necessarily main.
func tunRoutes(index, table int) (map[netip.Prefix]bool, error) {
	if table <= 0 {
		return nil, errors.New("unknown TUN policy table") // RT_TABLE_UNSPEC would combine unrelated tables
	}
	out := map[netip.Prefix]bool{}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rows, err := netlink.RouteListFiltered(family, &netlink.Route{LinkIndex: index, Table: table}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if row.Type != unix.RTN_UNICAST || row.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
				continue
			}
			if row.Dst == nil {
				addr := netip.IPv4Unspecified()
				if family == netlink.FAMILY_V6 {
					addr = netip.IPv6Unspecified()
				}
				out[netip.PrefixFrom(addr, 0)] = true
			} else if p, err := netip.ParsePrefix(row.Dst.String()); err == nil {
				out[p.Masked()] = true
			}
		}
	}
	return out, nil
}
