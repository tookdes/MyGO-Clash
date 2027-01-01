package corehost

import (
	"context"
	"fmt"
	"net"
	"testing"
	"testing/synctest"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestSequenceProbeCannotMaskDialFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &sequenceFake{name: "a", kind: C.Trojan}
		b := &sequenceFake{name: "b", kind: C.Trojan}
		m, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{a, b}}, "a", "b")
		ctx := t.Context()
		g.check(ctx)
		_, _ = g.DialContext(ctx, nil)
		g.check(ctx) // the immediate wake caused by the failed business dial
		if g.Now() != "a" || g.current.Failures != 1 {
			t.Fatal(m.status())
		}
		_, _ = g.ListenPacketContext(ctx, nil)
		for range 4 {
			g.check(ctx)
			if g.Now() != "b" || g.byName["a"].Failures != 2 {
				t.Fatal("probe burst sent traffic straight back", m.status())
			}
		}
		time.Sleep(30 * time.Second)
		g.check(ctx)
		if g.Now() != "a" {
			t.Fatal("no trial after recovery", m.status())
		}
		_, _ = g.DialContext(ctx, nil)
		g.check(ctx)
		time.Sleep(30 * time.Second)
		g.check(ctx)
		if g.Now() != "b" || a.tcp != 2 || a.udp != 1 || b.tcp+b.udp != 0 {
			t.Fatal("failed trial did not back off or payload replayed", m.status())
		}
	})
}

func TestSequenceRealRecovery(t *testing.T) {
	a := newStartupNode("a")
	close(a.release)
	_, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{a}}, "a")
	ctx := t.Context()
	g.check(ctx)
	fail := func(err error) {
		p, _ := g.forDial(ctx)
		g.dialResult(ctx, p, fmt.Errorf("wrapped: %w", err))
	}
	for _, err := range []error{context.Canceled, net.ErrClosed, C.ErrNotSupport} {
		fail(err)
	}
	if g.current.Failures != 0 || len(g.wake) != 0 {
		t.Fatal("non-route error counted")
	}
	late, _ := g.forDial(ctx)
	fail(context.DeadlineExceeded)
	g.dialResult(ctx, late, nil)
	if g.current.Failures != 1 {
		t.Fatal("late success erased a newer failure")
	}
	if _, err := g.DialContext(ctx, nil); err != nil || g.current.Failures != 0 {
		t.Fatal("real TCP success did not clear failures", err)
	}
	fail(context.DeadlineExceeded)
	if _, err := g.ListenPacketContext(ctx, nil); err != nil || g.current.Failures != 0 {
		t.Fatal("real UDP success did not clear failures", err)
	}
}

type successfulHandshake struct{ earlyTestConn }

func (*successfulHandshake) Write(b []byte) (int, error) { return len(b), nil }

type handshakeProxy struct{ *sequenceFake }

func (*handshakeProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return &successfulHandshake{}, nil
}

func TestSequenceRecoveryWaitsForHandshake(t *testing.T) {
	a := &handshakeProxy{&sequenceFake{name: "a", kind: C.Trojan}}
	_, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{a}}, "a")
	g.check(t.Context())
	_, _ = g.ListenPacketContext(t.Context(), nil)
	ctx, cancel := context.WithCancel(t.Context())
	c, err := g.DialContext(ctx, nil)
	cancel()
	if err != nil || g.current.Failures != 1 {
		t.Fatal("pending handshake counted as a success", err)
	}
	if _, err := c.Write([]byte{1}); err != nil || g.current.Failures != 0 {
		t.Fatal("confirmed handshake did not recover the node", err)
	}
}

func TestSequencePassiveReloadAndProviderEpoch(t *testing.T) {
	const raw = "proxies: [{name: a}]"
	a := &earlyTestProxy{&sequenceFake{name: "a", kind: C.Trojan}, &earlyTestConn{}}
	provider := &sequenceProvider{members: []C.Proxy{a}}
	old, prev := sequenceFixture(t, provider, "a")
	old.inherit(nil, raw)
	ctx := t.Context()
	prev.check(ctx)
	c, _ := prev.DialContext(ctx, nil)
	_, _ = c.Write([]byte{1})
	m, g := sequenceFixture(t, provider, "a")
	m.inherit(old, raw)
	g.check(ctx)
	late, _ := g.DialContext(ctx, nil)
	if g.current.Failures != 1 {
		t.Fatal("reload or pending handshake cleared passive evidence")
	}
	provider.members = nil
	provider.version++
	if g.Now() != "" {
		t.Fatal("retired provider still selected")
	}
	provider.members = []C.Proxy{a}
	provider.version++
	g.check(ctx)
	_, _ = late.Write([]byte{2})
	if g.current.Failures != 0 || len(g.wake) != 0 {
		t.Fatal("late handshake reached a new generation of the same adapter")
	}
}
