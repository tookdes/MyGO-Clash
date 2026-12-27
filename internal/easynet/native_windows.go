//go:build windows && (amd64 || arm64)

package easynet

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"unsafe"

	tun "github.com/metacubex/sing-tun"
	"golang.org/x/sys/windows"
)

// Verify the actual identity, not just a requested service-mode setting.
func openNative(ctx context.Context, p netip.Prefix) (io.ReadWriteCloser, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil || !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) || !token.IsElevated() {
		return nil, errors.New("EasyTier TUN requires the LocalSystem core service")
	}
	if err := checkNativeNetworks(p); err != nil {
		return nil, err
	}
	// sing-tun can fall back to OpenAdapter on name collision. Use a fresh
	// unpredictable alias and check its requested GUID before assigning any IP.
	name := "MyGO-ET-" + rand.Text()
	if _, err := nativeAdapter(name, false); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Leave Inet4Address empty: sing-tun's address setter would also enable
	// forwarding and write DNS settings, even with DNSModeDisabled.
	dev, err := tun.New(tun.Options{Name: name})
	if err != nil {
		return nil, fmt.Errorf("EasyTier Wintun creation: %w", err)
	}
	luid, err := nativeAdapter(name, true)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = configureNative(luid, p)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("EasyTier Wintun setup: %w", err)
	}
	return dev, nil
}

func nativeAdapter(name string, created bool) (uint64, error) {
	var table *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(windows.MibIfTableNormalWithoutStatistics, &table); err != nil {
		return 0, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	// Match sing-tun v0.4.30 generateGUIDByDeviceName (not a security hash).
	hash := md5.Sum([]byte("wintun" + name))
	guid := *(*windows.GUID)(unsafe.Pointer(&hash))
	var luid uint64
	for _, row := range unsafe.Slice(&table.Table[0], table.NumEntries) {
		sameName := strings.EqualFold(windows.UTF16ToString(row.Alias[:]), name)
		if !sameName && row.InterfaceGuid != guid {
			continue
		}
		if !created || !sameName || row.InterfaceGuid != guid || luid != 0 {
			return 0, errors.New("EasyTier TUN interface collision")
		}
		luid = row.InterfaceLuid
	}
	if created && luid == 0 {
		return 0, errors.New("EasyTier TUN interface identity not verified")
	}
	return luid, nil
}

func checkNativeNetworks(p netip.Prefix) error {
	var addresses *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_INET, &addresses); err != nil {
		return err
	}
	defer windows.FreeMibTable(unsafe.Pointer(addresses))
	for _, row := range unsafe.Slice(&addresses.Table[0], addresses.NumEntries) {
		a := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
		if err := nativeConflict(p, netip.PrefixFrom(netip.AddrFrom4(a.Addr), int(row.OnLinkPrefixLength))); err != nil {
			return err
		}
	}
	var routes *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &routes); err != nil {
		return err
	}
	defer windows.FreeMibTable(unsafe.Pointer(routes))
	for _, row := range routes.Rows() {
		d := row.DestinationPrefix
		if d.PrefixLength == 0 { // an existing default route is not a local subnet
			continue
		}
		var ip [4]byte
		binary.LittleEndian.PutUint32(ip[:], d.Prefix.Data[0])
		if err := nativeConflict(p, netip.PrefixFrom(netip.AddrFrom4(ip), int(d.PrefixLength))); err != nil {
			return err
		}
	}
	return nil
}

func configureNative(luid uint64, p netip.Prefix) error {
	iphlp := windows.NewLazySystemDLL("iphlpapi.dll")
	link := windows.MibIpInterfaceRow{Family: windows.AF_INET, InterfaceLuid: luid}
	if err := windows.GetIpInterfaceEntry(&link); err != nil {
		return err
	}
	link.ForwardingEnabled, link.WeakHostReceive, link.WeakHostSend = 0, 0, 0
	link.SitePrefixLength, link.DadTransmits, link.NlMtu = 0, 0, nativeMTU
	if code, _, _ := iphlp.NewProc("SetIpInterfaceEntry").Call(uintptr(unsafe.Pointer(&link))); code != 0 {
		return windows.Errno(code)
	}
	var row windows.MibUnicastIpAddressRow
	iphlp.NewProc("InitializeUnicastIpAddressEntry").Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	row.OnLinkPrefixLength = uint8(p.Bits())
	row.ValidLifetime, row.PreferredLifetime = 0xffffffff, 0xffffffff
	row.DadState = 4 // IpDadStatePreferred
	a := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
	a.Family, a.Addr = windows.AF_INET, p.Addr().As4()
	if code, _, _ := iphlp.NewProc("CreateUnicastIpAddressEntry").Call(uintptr(unsafe.Pointer(&row))); code != 0 {
		return windows.Errno(code)
	}
	return nil
}
