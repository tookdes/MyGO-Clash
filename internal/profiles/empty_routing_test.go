package profiles

import (
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/enhance"
)

func TestLastProfileRemovedCannotBecomeDirect(t *testing.T) {
	m := newManager(t)
	p, err := m.Create(t.Context(), NewProfile{Type: TypeLocal, Name: "only", Content: sub})
	if err != nil {
		t.Fatal(err)
	}
	in := Inputs{Base: enhance.Base{Mode: "global", MixedPort: 7897, Tun: enhance.Tun{Enable: true}}}
	before, err := m.Generate(t.Context(), in)
	if err != nil || before.Bare || before.Core.String("mode") != "global" {
		t.Fatal("changed active profile", err)
	}
	if err := m.Delete(p.UID); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"rule", "global", "direct"} {
		in.Base.Mode = mode
		rt, err := m.Generate(t.Context(), in)
		if err != nil || !rt.Bare {
			t.Fatal("not a bare configuration", err)
		}
		rules := rt.Core.Slice("rules")
		if !slices.Contains(rules, any("MATCH,REJECT")) || slices.Contains(rules, any("MATCH,DIRECT")) || rt.Core.String("mode") == "global" || (mode == "direct") != (rt.Core.String("mode") == "direct") {
			t.Fatal(mode, rt.Core.String("mode"), rules)
		}
	}
}
