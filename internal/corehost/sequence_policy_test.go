package corehost

import (
	"errors"
	"testing"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

func TestSequenceFileProviderNeedsFreshCheck(t *testing.T) {
	const raw = "proxy-providers: {local: {type: file, path: nodes.yaml}}\n"
	fixture := func(down bool) (*sequenceManager, *sequenceGroup) {
		file := &sequenceFake{name: "a", provider: "local", addr: "host:443", kind: C.Trojan, down: down}
		static := &sequenceFake{name: "b", kind: C.Vmess}
		return sequenceFixtureWithOptions(t, outboundgroup.GroupCommonOption{Name: "group"}, []P.ProxyProvider{
			&sequenceProvider{name: "local", file: true, members: []C.Proxy{file}},
			&sequenceProvider{members: []C.Proxy{static}},
		}, "a", "b")
	}
	old, g := fixture(false)
	old.inherit(nil, raw)
	g.check(t.Context())
	if g.Now() != "a" {
		t.Fatal("file node not selected initially")
	}
	// The credentials changed on disk, but all exposed metadata stayed equal.
	m, next := fixture(true)
	m.inherit(old, raw+"mixed-port: 7891\n")
	if next.Now() != "b" || next.byName["a"].Healthy || next.byName["a"].Hits != 0 {
		t.Fatal("file health inherited or static route lost")
	}
	next.check(t.Context())
	if next.Now() != "b" || next.byName["a"].Failures != 1 {
		t.Fatal("failed file credential recheck did not keep static route")
	}
}

type sequenceTCPOnly struct{ *sequenceFake }

func (*sequenceTCPOnly) SupportUDP() bool { return false }

func TestSequenceUDPGroupPolicy(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		a := &sequenceTCPOnly{&sequenceFake{name: "tcp", kind: C.Trojan}}
		b := &sequenceFake{name: "udp", kind: C.Vmess}
		provider := &sequenceProvider{members: []C.Proxy{a}}
		_, g := sequenceFixtureWithOptions(t, outboundgroup.GroupCommonOption{Name: "group", DisableUDP: disabled}, []P.ProxyProvider{provider}, "udp", "tcp")
		g.check(t.Context())
		if _, err := g.ListenPacketContext(t.Context(), nil); !errors.Is(err, C.ErrNotSupport) || a.udp != 0 {
			t.Fatal("UDP reached TCP-only leaf")
		}
		provider.members = []C.Proxy{a, b}
		provider.version++
		g.check(t.Context())
		g.check(t.Context())
		_, err := g.ListenPacketContext(t.Context(), nil)
		if g.Now() != "udp" || g.Selector.Now() != "tcp" || errors.Is(err, C.ErrNotSupport) != disabled || (b.udp == 1) == disabled {
			t.Fatalf("disable-udp=%v: err=%v packets=%d", disabled, err, b.udp)
		}
	}
}
