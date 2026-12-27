package easynet

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"sync"
	"time"

	et "github.com/easytier/easytier/easytier-go"
	mesh "github.com/metacubex/mihomo/component/easytier"
)

const nativeMTU = 1380

func nativePrefix(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is4() || p.Bits() < 16 || p.Bits() > 30 || !p.Addr().IsPrivate() || !nativeHost(p, p.Addr()) {
		return netip.Prefix{}, errors.New("EasyTier TUN requires a fixed private IPv4 host address with /16 to /30 prefix")
	}
	return p, nil
}

func nativeConflict(p, other netip.Prefix) error {
	if !other.IsValid() || p.Overlaps(other) {
		return errors.New("EasyTier TUN subnet conflicts with a local interface or route")
	}
	return nil
}

func nativeHost(p netip.Prefix, ip netip.Addr) bool {
	if !p.Contains(ip) {
		return false
	}
	b := ip.As4()
	mask := uint32(1)<<(32-p.Bits()) - 1
	host := binary.BigEndian.Uint32(b[:]) & mask
	return host != 0 && host != mask
}

// This is a host endpoint, never a subnet router. Refuse IP options (including
// source routing), encapsulation, redirects, broadcast and reflected traffic.
func nativePacket(p netip.Prefix, packet []byte, inbound bool) bool {
	if len(packet) < 20 || len(packet) > nativeMTU || packet[0] != 0x45 || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return false
	}
	fragment := binary.BigEndian.Uint16(packet[6:8])
	if fragment&0x8000 != 0 || len(packet) == 20 || fragment&0x1fff == 0 && len(packet) < 28 {
		return false
	}
	switch packet[9] {
	case 6, 17: // TCP, UDP
	case 1: // ICMP; reject redirects.
		if fragment&0x1fff == 0 && packet[20] == 5 {
			return false
		}
	default:
		return false
	}
	local := netip.AddrFrom4([4]byte(packet[12:16]))
	peer := netip.AddrFrom4([4]byte(packet[16:20]))
	if inbound {
		local, peer = peer, local
	}
	return local == p.Addr() && peer != local && nativeHost(p, peer)
}

// The caller must gate this on explicit opt-in, service mode and a manual
// network (no DHCP or configuration server), and must not run drain alongside it.
func startNative(ctx context.Context, i *et.Instance, prefix string) (func(), <-chan error, error) {
	p, err := nativePrefix(prefix)
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if i == nil || i.State() != et.StateRunning {
		return nil, nil, errors.New("EasyTier TUN requires a running instance")
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	info, err := i.ShowNodeInfo(check)
	cancel()
	if err != nil || info == nil {
		return nil, nil, errors.New("EasyTier TUN cannot verify node address")
	}
	ip, err := mesh.ParseNodeIPv4(info.GetIpv4Addr())
	if err != nil || ip != p.Addr() {
		return nil, nil, errors.New("EasyTier TUN node address mismatch")
	}
	dev, err := openNative(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	stop, failed := pumpNative(ctx, i, p, dev)
	return stop, failed, nil
}

type nativePackets interface {
	SendPacket(context.Context, []byte) error
	ReceivePacket(context.Context) ([]byte, error)
}

func pumpNative(parent context.Context, i nativePackets, p netip.Prefix, dev io.ReadWriteCloser) (func(), <-chan error) {
	ctx, cancel := context.WithCancel(parent)
	failed := make(chan error, 1)
	done := make(chan struct{})
	var first sync.Once
	var wg sync.WaitGroup
	run := func(fn func() error) {
		wg.Go(func() {
			if err := fn(); err != nil && ctx.Err() == nil {
				first.Do(func() {
					failed <- err
					cancel()
				})
			}
		})
	}
	run(func() error {
		buf := make([]byte, 65535)
		for ctx.Err() == nil {
			n, err := dev.Read(buf)
			if err != nil {
				return err
			}
			if nativePacket(p, buf[:n], false) {
				if err := i.SendPacket(ctx, buf[:n]); err != nil {
					return err
				}
			}
		}
		return nil
	})
	run(func() error {
		for ctx.Err() == nil {
			packet, err := i.ReceivePacket(ctx)
			if err != nil {
				return err
			}
			if nativePacket(p, packet, true) {
				if _, err := dev.Write(packet); err != nil {
					return err
				}
			}
		}
		return nil
	})
	go func() {
		<-ctx.Done()
		_ = dev.Close() // also interrupts a blocked Read
		wg.Wait()
		close(done)
	}()
	return func() { cancel(); <-done }, failed
}
