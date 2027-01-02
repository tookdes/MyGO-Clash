//go:build linux

package netlease

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	nl "github.com/mdlayher/netlink"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

// sagernet/netlink's RuleList loses the action, protocol and some selectors.
// Keep all attributes, including ones unknown to this version of the client.
const headerLen = 12 // struct fib_rule_hdr

// linux/fib_rules.h: these were added after FRA_FLOWLABEL_MASK. Newer
// kernels materialize U16_MAX for an exact port even if the request omitted
// the mask. No other mask or range is interchangeable with that request.
const (
	fraSportMask = 28
	fraDportMask = 29
)

func fingerprint(data []byte) (rule, error) {
	if len(data) < headerLen {
		return rule{}, errors.New("netlease: short fib_rule_hdr")
	}
	h := slices.Clone(data[:headerLen])
	flags := binary.NativeEndian.Uint32(h[8:])
	// These describe current link/target availability, not rule identity.
	flags &^= unix.FIB_RULE_IIF_DETACHED | unix.FIB_RULE_OIF_DETACHED | unix.FIB_RULE_UNRESOLVED
	binary.NativeEndian.PutUint32(h[8:], flags)
	attrs, err := nl.UnmarshalAttributes(data[headerLen:])
	if err != nil {
		return rule{}, err
	}
	slices.SortFunc(attrs, func(a, b nl.Attribute) int { return cmp.Compare(a.Type, b.Type) })
	key := slot{Family: h[0]}
	var exactSrc, exactDst bool
	keep := attrs[:0]
	for _, a := range attrs {
		switch a.Type {
		case unix.FRA_SPORT_RANGE, unix.FRA_DPORT_RANGE:
			exact := len(a.Data) == 4 && binary.NativeEndian.Uint16(a.Data) == binary.NativeEndian.Uint16(a.Data[2:])
			if a.Type == unix.FRA_SPORT_RANGE {
				exactSrc = exact
			} else {
				exactDst = exact
			}
		case fraSportMask, fraDportMask:
			if ((a.Type == fraSportMask && exactSrc) || (a.Type == fraDportMask && exactDst)) && len(a.Data) == 2 && binary.NativeEndian.Uint16(a.Data) == 0xffff {
				continue
			}
		case unix.FRA_TABLE:
			// The kernel repeats this attribute in the 8-bit header,
			// substituting RT_TABLE_COMPAT for tables above 255.
			h[4] = 0
		case unix.FRA_PRIORITY:
			if len(a.Data) != 4 {
				return rule{}, errors.New("netlease: invalid priority")
			}
			key.Priority = binary.NativeEndian.Uint32(a.Data)
		case unix.FRA_PROTOCOL:
			if len(a.Data) != 1 {
				return rule{}, errors.New("netlease: invalid protocol")
			}
			key.Protocol = a.Data[0]
		case unix.FRA_SUPPRESS_PREFIXLEN:
			if len(a.Data) == 4 && binary.NativeEndian.Uint32(a.Data) == ^uint32(0) {
				continue // kernel default, absent in creation requests
			}
		}
		keep = append(keep, a)
	}
	body, err := nl.MarshalAttributes(keep)
	if err != nil {
		return rule{}, err
	}
	wire := append(h, body...)
	return rule{identity{key, sha256.Sum256(wire)}, wire}, nil
}

// Encode precisely the rule variants produced by the pinned sing-tun. Fail
// closed on unsupported fields rather than silently broadening a selector.
func encode(r *netlink.Rule, protocol uint8) (rule, error) {
	if (r.Family != unix.AF_INET && r.Family != unix.AF_INET6) || r.Priority <= 0 || uint64(r.Priority) > 1<<32-1 ||
		r.Table < -1 || r.Table > 1<<32-1 || r.Flow != -1 || r.TunID != 0 || r.Tos != 0 || r.IPProto != 0 || r.SuppressIfgroup != -1 ||
		(r.Type != 0 && r.Type != unix.FR_ACT_UNREACHABLE) || strings.ContainsRune(r.IifName+r.OifName, 0) {
		return rule{}, errors.New("netlease: unsupported policy rule")
	}
	h := make([]byte, headerLen)
	h[0] = byte(r.Family)
	if r.Invert {
		binary.NativeEndian.PutUint32(h[8:], unix.FIB_RULE_INVERT)
	}
	a := nl.NewAttributeEncoder()
	a.Uint32(unix.FRA_PRIORITY, uint32(r.Priority))
	a.Uint8(unix.FRA_PROTOCOL, protocol)
	a.Uint32(unix.FRA_TABLE, uint32(max(0, r.Table)))
	switch {
	case r.Type != 0:
		h[7] = r.Type
	case r.Table >= 0:
		h[7] = unix.FR_ACT_TO_TBL
	case r.Goto >= 0:
		h[7] = unix.FR_ACT_GOTO
		a.Uint32(unix.FRA_GOTO, uint32(r.Goto))
	default:
		h[7] = unix.FR_ACT_NOP
	}
	if r.Src.IsValid() {
		h[2] = byte(r.Src.Bits())
		a.Bytes(unix.FRA_SRC, r.Src.Addr().AsSlice())
	}
	if r.Dst.IsValid() {
		h[1] = byte(r.Dst.Bits())
		a.Bytes(unix.FRA_DST, r.Dst.Addr().AsSlice())
	}
	if r.IifName != "" {
		a.String(unix.FRA_IIFNAME, r.IifName)
	}
	if r.OifName != "" {
		a.String(unix.FRA_OIFNAME, r.OifName)
	}
	if r.SuppressPrefixlen >= 0 {
		a.Uint32(unix.FRA_SUPPRESS_PREFIXLEN, uint32(r.SuppressPrefixlen))
	}
	if r.MarkSet && r.Mark != 0 {
		a.Uint32(unix.FRA_FWMARK, r.Mark)
	}
	if r.Mask >= 0 || r.MarkSet && r.Mark != 0 {
		a.Uint32(unix.FRA_FWMASK, uint32(r.Mask)) // -1 is the kernel's implicit full mask
	}
	port := func(kind uint16, p *netlink.RulePortRange) {
		if p != nil {
			b := binary.NativeEndian.AppendUint16(nil, p.Start)
			a.Bytes(kind, binary.NativeEndian.AppendUint16(b, p.End))
		}
	}
	port(unix.FRA_SPORT_RANGE, r.Sport)
	port(unix.FRA_DPORT_RANGE, r.Dport)
	if p := r.UIDRange; p != nil {
		b := binary.NativeEndian.AppendUint32(nil, p.Start)
		a.Bytes(unix.FRA_UID_RANGE, binary.NativeEndian.AppendUint32(b, p.End))
	}
	body, err := a.Encode()
	if err != nil {
		return rule{}, err
	}
	return fingerprint(append(h, body...))
}

func planRules(input []*netlink.Rule, baseline []rule, seed byte) ([]rule, error) {
	used := bySlot(baseline)
	var out []rule
	for _, r := range input {
		if r.Type == unix.FR_ACT_UNREACHABLE {
			// Match sing-tun's strict-route fallback on IPv4-only kernels.
			fd, err := unix.Socket(r.Family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if errors.Is(err, unix.EAFNOSUPPORT) {
				continue
			}
			if err == nil {
				unix.Close(fd)
			}
		}
		const count = lastTag - firstTag + 1
		var tag byte
		for i := range count {
			candidate := byte(firstTag + (int(seed)+i)%count)
			if _, taken := used[slot{uint8(r.Family), uint32(r.Priority), candidate}]; !taken {
				tag = candidate
				break
			}
		}
		if tag == 0 {
			return nil, errors.New("netlease: no unambiguous protocol slot")
		}
		row, err := encode(r, tag)
		if err != nil {
			return nil, err
		}
		used[row.Slot] = nil
		out = append(out, row)
	}
	return out, nil
}

type routeSocket struct{ *nl.Conn }

func (c routeSocket) list() ([]rule, error) {
	msgs, err := c.Execute(nl.Message{Header: nl.Header{Type: unix.RTM_GETRULE, Flags: nl.Request | nl.Dump}, Data: make([]byte, headerLen)})
	if err != nil {
		return nil, err
	}
	var rules []rule
	var protocol bool
	for _, msg := range msgs {
		if msg.Header.Flags&nl.DumpInterrupted != 0 || msg.Header.Type != unix.RTM_NEWRULE {
			return nil, errors.New("netlease: incomplete rule dump")
		}
		r, err := fingerprint(msg.Data)
		if err != nil {
			return nil, err
		}
		protocol = protocol || r.Slot.Protocol != 0
		rules = append(rules, r)
	}
	if !protocol {
		return nil, errors.New("netlease: kernel does not report rule protocols")
	}
	return rules, nil
}

func (c routeSocket) add(r rule) error {
	_, err := c.Execute(nl.Message{Header: nl.Header{Type: unix.RTM_NEWRULE, Flags: nl.Request | nl.Create | nl.Excl | nl.Acknowledge}, Data: r.data})
	if err != nil {
		return fmt.Errorf("add policy rule %d: %w", r.Slot.Priority, err)
	}
	return nil
}

func (c routeSocket) remove(r rule) error {
	_, err := c.Execute(nl.Message{Header: nl.Header{Type: unix.RTM_DELRULE, Flags: nl.Request | nl.Acknowledge}, Data: r.data})
	return err
}

func openSocket() (routeSocket, error) {
	c, err := nl.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return routeSocket{}, err
	}
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		c.Close()
		return routeSocket{}, err
	}
	return routeSocket{c}, nil
}
