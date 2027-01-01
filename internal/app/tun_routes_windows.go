package app

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

func tunRoutes(index, _ int) (map[netip.Prefix]bool, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	out := map[netip.Prefix]bool{}
	for _, row := range table.Rows() {
		if int(row.InterfaceIndex) != index || row.ValidLifetime == 0 || row.Loopback != 0 {
			continue
		}
		dst := &row.DestinationPrefix.Prefix
		var addr netip.Addr
		switch dst.Family {
		case windows.AF_INET:
			addr = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(dst)).Addr)
		case windows.AF_INET6:
			addr = netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(dst)).Addr)
		default:
			continue
		}
		out[netip.PrefixFrom(addr, int(row.DestinationPrefix.PrefixLength)).Masked()] = true
	}
	return out, nil
}
