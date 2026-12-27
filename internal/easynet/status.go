package easynet

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	et "github.com/easytier/easytier/easytier-go"
	mesh "github.com/metacubex/mihomo/component/easytier"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

type management interface {
	ShowNodeInfo(context.Context) (*et.NodeInfo, error)
	ListRoute(context.Context) ([]*et.Route, error)
	ListPeer(context.Context) ([]*et.PeerInfo, error)
}

func snapshot(ctx context.Context, m management) (coreapi.EasyTierStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st := pending("Running", "")
	info, err := m.ShowNodeInfo(ctx)
	if err != nil || info == nil {
		return st, errors.New("EasyTier node status unavailable")
	}
	st.Hostname = info.GetHostname()
	if ip, err := mesh.ParseNodeIPv4(info.GetIpv4Addr()); err == nil && ip.Is4() {
		st.IPv4 = ip.String()
	}
	routes, err := m.ListRoute(ctx)
	if err != nil {
		return st, errors.New("EasyTier route status unavailable")
	}
	peers, err := m.ListPeer(ctx)
	if err != nil {
		return st, errors.New("EasyTier peer status unavailable")
	}
	byID := make(map[uint32]*coreapi.EasyTierPeer)
	for _, p := range peers {
		if p == nil || p.GetPeerId() == info.GetPeerId() {
			continue
		}
		peer := &coreapi.EasyTierPeer{ID: p.GetPeerId(), Direct: len(p.GetConns()) > 0}
		for _, conn := range p.GetConns() {
			stats := conn.GetStats()
			peer.RxBytes += stats.GetRxBytes()
			peer.TxBytes += stats.GetTxBytes()
			ms := int((stats.GetLatencyUs() + 999) / 1000)
			if peer.LatencyMS == 0 || ms > 0 && ms < peer.LatencyMS {
				peer.LatencyMS = ms
			}
		}
		byID[peer.ID] = peer
	}
	for _, r := range routes {
		if r == nil || r.GetPeerId() == info.GetPeerId() {
			continue
		}
		p := byID[r.GetPeerId()]
		if p == nil {
			p = &coreapi.EasyTierPeer{ID: r.GetPeerId(), LatencyMS: int(r.GetPathLatency())}
			byID[p.ID] = p
		}
		p.Hostname = r.GetHostname()
		if a := r.GetIpv4Addr().GetAddress(); a != nil {
			p.IPv4 = mesh.IPv4FromUint32(a.GetAddr()).String()
		}
		p.Routes = validRoutes(r.GetProxyCidrs())
	}
	for _, p := range byID {
		st.Peers = append(st.Peers, *p)
		st.Routes = append(st.Routes, p.Routes...)
	}
	slices.SortFunc(st.Peers, func(a, b coreapi.EasyTierPeer) int { return cmp.Compare(a.ID, b.ID) })
	st.Routes = validRoutes(st.Routes)
	return st, nil
}

func validRoutes(routes []string) []string {
	var out []string
	for _, raw := range routes {
		if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is4() && p.Bits() > 0 {
			out = append(out, p.Masked().String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
