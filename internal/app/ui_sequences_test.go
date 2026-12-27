package app

import (
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestSequenceLeaf(t *testing.T) {
	for _, p := range []ProxyItem{
		{Name: "DIRECT", Type: "Http"}, {Name: "alias", Type: "Direct"},
		{Name: "alias", Type: "RejectDrop"}, {Name: "alias", Type: "Compatible"},
		{Name: "alias", Type: "Selector"}, {Name: "alias", Type: "Fallback"},
		{Name: "alias", Type: "Vless", IsGroup: true}, {Name: "unknown"},
	} {
		if sequenceLeaf(p) {
			t.Errorf("non-leaf accepted: %+v", p)
		}
	}
	if !sequenceLeaf(ProxyItem{Name: "node", Type: "Vless"}) {
		t.Fatal("leaf rejected")
	}
}

func TestReplaceSequenceScope(t *testing.T) {
	rules := []coreapi.Sequence{
		{ProfileUID: "a", Group: "g", Order: []string{"old"}},
		{ProfileUID: "b", Group: "g"},
		{ProfileUID: "a", Group: "other"},
	}
	r := coreapi.Sequence{ProfileUID: "a", Group: "g", Order: []string{"second", "first"}}
	next := replaceSequence(rules, r, false)
	if len(next) != 3 || !slices.Equal(next[2].Order, r.Order) || rules[0].Order[0] != "old" {
		t.Fatalf("replacement lost order or changed source: %+v", next)
	}
	left := replaceSequence(next, r, true)
	if len(left) != 2 || left[0].ProfileUID != "b" || left[1].Group != "other" {
		t.Fatalf("deletion crossed profile or group: %+v", left)
	}
}
