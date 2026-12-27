package easynet

import (
	"context"
	"errors"
	"net/netip"

	et "github.com/easytier/easytier/easytier-go"
	"github.com/metacubex/mihomo/adapter/outbound"
	mesh "github.com/metacubex/mihomo/component/easytier"
	C "github.com/metacubex/mihomo/constant"
	D "github.com/miekg/dns"
)

// Each configuration owns a disposable adapter, not the underlying instance.
type Adapter struct {
	*outbound.Base
	node *Node
}

func NewAdapter(n *Node, name string) *Adapter {
	return &Adapter{Base: outbound.NewBase(outbound.BaseOption{Name: name, Addr: "easytier", Type: C.EasyTier, UDP: true}), node: n}
}

func (a *Adapter) Close() error                  { return nil }
func (a *Adapter) SupportUOT() bool              { return false }
func (a *Adapter) IsL3Protocol(*C.Metadata) bool { return true }

func (n *Node) namesLocked() []mesh.Node {
	var nodes []mesh.Node
	add := func(name, address string) {
		if ip, err := netip.ParseAddr(address); err == nil && ip.Is4() {
			nodes = append(nodes, mesh.Node{Hostname: name, IPv4: ip})
		}
	}
	add(n.status.Hostname, n.status.IPv4)
	for _, p := range n.status.Peers {
		add(p.Hostname, p.IPv4)
	}
	return nodes
}

func (a *Adapter) destination(m *C.Metadata) (*et.Instance, netip.Addr, error) {
	n := a.node
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.instance == nil {
		return nil, netip.Addr{}, errors.New("EasyTier not ready")
	}
	ip := m.DstIP.Unmap()
	if m.Host != "" {
		if literal, err := netip.ParseAddr(m.Host); err == nil {
			ip = literal.Unmap()
		} else if overlay, ok := mesh.LookupOverlayHost(m.Host, n.zone, n.namesLocked()); ok {
			ip = overlay
		} else if mesh.IsMagicDNS(m.Host, n.zone) {
			return nil, netip.Addr{}, errors.New("unknown EasyTier host")
		}
	}
	if !ip.Is4() {
		return nil, netip.Addr{}, errors.New("EasyTier requires an IPv4 destination")
	}
	return n.instance, ip, nil
}

func (a *Adapter) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	i, ip, err := a.destination(m)
	if err != nil {
		return nil, err
	}
	conn, err := i.Dial(ctx, "tcp4", netip.AddrPortFrom(ip, m.DstPort).String())
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, a), nil
}

func (a *Adapter) ResolveUDP(ctx context.Context, m *C.Metadata) error {
	_, ip, err := a.destination(m)
	if err == nil {
		m.DstIP = ip
	}
	return err
}

func (a *Adapter) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	i, ip, err := a.destination(m)
	if err != nil {
		return nil, err
	}
	m.DstIP = ip
	pc, err := i.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	return outbound.NewPacketConn(pc, a), nil
}

type DNSClient struct {
	Name string
	Node *Node
}

func (c DNSClient) Address() string  { return "easytier://" + c.Name }
func (c DNSClient) ResetConnection() {}

func (c DNSClient) ExchangeContext(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if msg == nil || len(msg.Question) != 1 {
		return nil, errors.New("expected one EasyTier DNS question")
	}
	n := c.Node
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.status.BackendState != "Running" {
		return nil, errors.New("EasyTier DNS not ready")
	}
	nodes := n.namesLocked()
	q := msg.Question[0]
	out := new(D.Msg).SetReply(msg)
	hdr := D.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: D.ClassINET, Ttl: 30}
	if q.Qtype == D.TypePTR {
		ip, ok := mesh.ParsePTRIPv4(q.Name)
		if name, found := mesh.LookupOverlayPTR(ip, n.zone, nodes); ok && found {
			out.Answer = []D.RR{&D.PTR{Hdr: hdr, Ptr: name}}
		} else {
			out.Rcode = D.RcodeNameError
		}
	} else if ip, ok := mesh.LookupOverlayHost(q.Name, n.zone, nodes); !ok {
		out.Rcode = D.RcodeNameError
	} else if q.Qtype == D.TypeA {
		out.Answer = []D.RR{&D.A{Hdr: hdr, A: ip.AsSlice()}}
	}
	return out, nil
}
