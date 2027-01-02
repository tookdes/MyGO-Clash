package corehost

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

type sequenceProvider struct {
	P.ProxyProvider
	mu      sync.Mutex
	version uint32
	members []C.Proxy
	file    bool
	name    string
}

func (p *sequenceProvider) VehicleType() P.VehicleType {
	if p.file {
		return P.File
	}
	return P.Compatible
}
func (p *sequenceProvider) Name() string { return p.name }

func (p *sequenceProvider) Version() uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.version
}
func (p *sequenceProvider) Proxies() []C.Proxy {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.members
}
func (p *sequenceProvider) replace(members ...C.Proxy) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.members = members
	p.version++
}
func (p *sequenceProvider) Touch() {}

type sequenceFake struct {
	C.Proxy
	name, addr, provider string
	kind                 C.AdapterType
	down                 bool
	checks, tcp, udp     int
	started, canceled    chan struct{}
}

func (p *sequenceFake) Name() string           { return p.name }
func (p *sequenceFake) Type() C.AdapterType    { return p.kind }
func (p *sequenceFake) Addr() string           { return p.addr }
func (p *sequenceFake) ProxyInfo() C.ProxyInfo { return C.ProxyInfo{ProviderName: p.provider} }
func (p *sequenceFake) SupportUDP() bool       { return true }
func (p *sequenceFake) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	p.checks++
	if p.started != nil {
		close(p.started)
		<-ctx.Done()
		close(p.canceled)
		return 0, ctx.Err()
	}
	if p.down {
		return 0, errors.New("offline")
	}
	return 42, nil
}

func (p *sequenceFake) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	p.tcp++
	return nil, errors.New("dial failed")
}

func (p *sequenceFake) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	p.udp++
	return nil, errors.New("packet failed")
}

func sequenceFixture(t *testing.T, provider *sequenceProvider, order ...string) (*sequenceManager, *sequenceGroup) {
	t.Helper()
	return sequenceFixtureWithOptions(t, outboundgroup.GroupCommonOption{Name: "group"}, []P.ProxyProvider{provider}, order...)
}

func sequenceFixtureWithOptions(t *testing.T, opts outboundgroup.GroupCommonOption, providers []P.ProxyProvider, order ...string) (*sequenceManager, *sequenceGroup) {
	t.Helper()
	s, err := outboundgroup.NewSelector(opts,
		outboundgroup.SelectorOption{}, &sequenceFake{name: "DIRECT"}, providers)
	if err != nil {
		t.Fatal(err)
	}
	ref := adapter.NewProxy(s)
	cfg := &config.Config{Proxies: map[string]C.Proxy{"group": ref}}
	m := new(sequenceManager)
	t.Cleanup(m.close)
	if err := m.bind(cfg, []coreapi.Sequence{{Group: "group", Enabled: true, Order: order}}); err != nil {
		t.Fatal(err)
	}
	return m, ref.Adapter().(*sequenceGroup)
}

func TestSequenceOrderAndRecovery(t *testing.T) {
	a := &sequenceFake{name: "a", kind: C.Trojan}
	b := &sequenceFake{name: "b", kind: C.Vmess}
	x := &sequenceFake{name: "unchecked", kind: C.Trojan}
	direct := &sequenceFake{name: "DIRECT", kind: C.Direct}
	provider := &sequenceProvider{members: []C.Proxy{x, direct, b, a}}
	m, g := sequenceFixture(t, provider, "DIRECT", "a", "a", "b")
	ctx := context.Background()
	if g.Unwrap(nil, true) != nil || g.Now() != "" {
		t.Fatal("unverified nodes must not be exposed before the first check")
	}
	g.check(ctx)
	g.ForceSet("unchecked")
	if g.Set("unchecked") == nil || g.Now() != "a" || x.checks != 0 || direct.checks != 0 || a.checks != 1 {
		t.Fatal(m.status())
	}
	a.down = true
	g.check(ctx)
	if g.Now() != "a" {
		t.Fatal("single failed probe caused switch")
	}
	g.check(ctx)
	if g.Now() != "b" {
		t.Fatal(m.status())
	}
	a.down = false
	g.check(ctx)
	if g.Now() != "b" {
		t.Fatal("premature failback")
	}
	g.check(ctx)
	if g.Now() != "a" {
		t.Fatal(m.status())
	}
	provider.replace(x, b, &sequenceFake{name: "a", kind: C.Vmess})
	if g.Now() != "b" {
		t.Fatal("new provider instance inherited old health")
	}
	provider.replace()
	if _, err := g.ListenPacketContext(ctx, nil); !errors.Is(err, errSequenceUnavailable) || !g.SupportUDP() {
		t.Fatal("empty provider must reject UDP without skipping the rule")
	}
}

func TestSequencePassiveNoReplay(t *testing.T) {
	a := &sequenceFake{name: "a", kind: C.Trojan}
	b := &sequenceFake{name: "b", kind: C.Vmess}
	m, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{a, b}}, "a", "b")
	ctx := context.Background()
	g.check(ctx)
	_, _ = g.DialContext(ctx, nil)
	_, _ = g.ListenPacketContext(ctx, nil)
	if a.tcp != 1 || a.udp != 1 || b.tcp+b.udp != 0 || g.Now() != "b" || len(g.wake) != 1 {
		t.Fatal(m.status())
	}
	if m.probe("missing") == nil || m.probe("group") != nil || len(g.wake) != 1 {
		t.Fatal("manual probe must coalesce with passive probe")
	}
}

func TestSequenceRebindCancelsProbe(t *testing.T) {
	p := &sequenceFake{name: "a", kind: C.Trojan, started: make(chan struct{}), canceled: make(chan struct{})}
	m, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{p}}, "a")
	m.start()
	select {
	case <-p.started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start")
	}
	if err := m.bind(&config.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.canceled:
	default:
		t.Fatal("bind returned before the old probe stopped")
	}
	if len(m.status()) != 0 || g.Unwrap(nil, false) != nil {
		t.Fatal("retired sequence remained active")
	}
}

func TestSequenceCloseScope(t *testing.T) {
	at := time.Now()
	info := &statistic.TrackerInfo{Chain: C.Chain{"a", "group", "parent"}, Start: at.Add(-time.Second)}
	if !sequenceOldChain(info, "group", "a", at) || sequenceOldChain(info, "parent", "a", at) || sequenceOldChain(info, "group", "b", at) {
		t.Fatal("must match the exact old outbound/group pair")
	}
	info.Start = at.Add(time.Second)
	if sequenceOldChain(info, "group", "a", at) {
		t.Fatal("new connections must survive")
	}
}
