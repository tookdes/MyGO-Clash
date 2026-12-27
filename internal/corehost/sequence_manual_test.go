package corehost

import (
	C "github.com/metacubex/mihomo/constant"
	"testing"
)

func TestTemporaryAllowlistChoice(t *testing.T) {
	a := &sequenceFake{name: "primary", kind: C.Vmess}
	b := &sequenceFake{name: "backup", kind: C.Trojan}
	m, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{a, b}}, a.name, b.name)
	ctx := t.Context()
	if m.selectTemporary("group", b.name) == nil {
		t.Fatal("unverified node accepted")
	}
	g.check(ctx)
	g.check(ctx)
	if m.selectTemporary("group", "DIRECT") == nil {
		t.Fatal("accepted DIRECT")
	}
	if err := m.selectTemporary("group", b.name); err != nil || g.Now() != b.name {
		t.Fatal(err, g.Now())
	}
	g.check(ctx)
	if g.Now() != b.name {
		t.Fatal("reused old streak")
	}
	g.check(ctx)
	if g.Now() != a.name {
		t.Fatal("priority not restored")
	}
}
