package corehost

import (
	"context"
	"errors"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestSequenceReloadPreservesVerifiedRoutes(t *testing.T) {
	const raw = "proxies: [{name: a, password: old}]\nrules: [MATCH,group]\n"
	fixture := func(addr string) (*sequenceManager, *sequenceGroup) {
		return sequenceFixture(t, &sequenceProvider{members: []C.Proxy{
			&sequenceFake{name: "a", kind: C.Trojan, addr: addr},
			&sequenceFake{name: "b", kind: C.Vmess, addr: "b:443"},
		}}, "a", "b")
	}
	old, g := fixture("a:443")
	old.inherit(nil, raw)
	g.check(t.Context())
	if err := old.selectTemporary("group", "b"); err != nil {
		t.Fatal(err)
	}
	m, next := fixture("a:443")
	m.inherit(old, raw+"mixed-port: 7891\n")
	old.close()
	if next.Now() != "b" || next.Unwrap(nil, false) == nil {
		t.Fatal("reload dropped verified temporary choice")
	}
	if next.byName["a"].Hits != 0 {
		t.Fatal("reload resurrected a stale probe streak")
	}
	next.check(t.Context())
	if next.Now() != "b" {
		t.Fatal("failback occurred prematurely")
	}
	next.check(t.Context())
	if next.Now() != "a" {
		t.Fatal("failback never happened")
	}
	changed, fresh := fixture("other:443")
	changed.inherit(m, raw)
	if fresh.Now() != "b" || fresh.byName["a"].Healthy {
		t.Fatal("inherited health for changed provider endpoint")
	}
	for _, mode := range []string{"credentials", "profile", "probe"} {
		r, g := fixture("a:443")
		cfg := raw
		switch mode {
		case "credentials":
			cfg = "proxies: [{name: a, password: changed}]"
		case "profile":
			g.rule.ProfileUID = "other"
		case "probe":
			g.rule.TestURL = "https://different.invalid"
		}
		r.inherit(m, cfg)
		if g.Now() != "" {
			t.Fatalf("inherited unverified %s", mode)
		}
	}
	for _, n := range next.nodes {
		n.proxy.(*sequenceFake).down = true
	}
	next.check(t.Context())
	next.check(t.Context())
	failed, blocked := fixture("a:443")
	failed.inherit(m, raw)
	if blocked.Now() != "" || blocked.byName["a"].Healthy || blocked.byName["a"].Failures != 2 {
		t.Fatal("reload cleared known failures")
	}
}

type earlyTestConn struct {
	C.Conn
	writes int
}

func (*earlyTestConn) NeedHandshake() bool           { return true }
func (*earlyTestConn) AppendToChains(C.ProxyAdapter) {}
func (c *earlyTestConn) Write([]byte) (int, error) {
	c.writes++
	return 0, errors.New("handshake failed")
}

type earlyTestProxy struct {
	*sequenceFake
	conn *earlyTestConn
}

func (p *earlyTestProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return p.conn, nil
}

func TestSequenceFirstWriteFailure(t *testing.T) {
	a := &earlyTestProxy{&sequenceFake{name: "a", kind: C.Trojan}, &earlyTestConn{}}
	b := &sequenceFake{name: "b", kind: C.Vmess}
	_, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{a, b}}, "a", "b")
	g.check(t.Context())
	ctx, cancel := context.WithCancel(t.Context())
	c, err := g.DialContext(ctx, nil)
	cancel() // callers cancel the dial context before writing to the stream
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := c.Write([]byte{1}); err == nil {
			t.Fatal("missing handshake error")
		}
	}
	if g.Now() != "a" || g.byName["a"].Failures != 1 {
		t.Fatal("counted more than the first write")
	}
	c, err = g.DialContext(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{2})
	if a.conn.writes != 3 || b.tcp != 0 || len(g.wake) != 1 || g.Now() != "b" {
		t.Fatal("missing failover, duplicate replay or missing probe")
	}
}
