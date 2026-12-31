package yamlx

import (
	"strings"
	"testing"
)

func TestYAMLBoundary(t *testing.T) {
	for name, raw := range map[string]string{
		"second":               "a: 1\n---\nb: 2",
		"empty second":         "a: 1\n---\n",
		"malformed tail":       "a: 1\n---\n[",
		"duplicate":            "proxies: [{name: a, 'name': b}]",
		"normalized duplicate": "1: a\n'1': b",
		"alias duplicate":      "x: &k name\nname: a\n*k : b",
		"complex key":          "? [name, x]\n: foo",
		"merge non-map":        "x: {<<: [{a: 1}, 2]}",
		"duplicate merge":      "x: {<<: {}, <<: {}}",
		"cycle":                "a: &a [*a]",
		"deep":                 strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1),
		"scalar aliases":       "v: &v '" + strings.Repeat("a", 64<<10) + "'\nlist:\n" + strings.Repeat("- *v\n", maxScalarBytes/(64<<10)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseValue([]byte(raw)); err == nil {
				t.Fatal("accepted invalid YAML")
			}
		})
	}
}

func TestYAMLSubscriptionMerges(t *testing.T) {
	m, err := Parse([]byte(`---
base: &base {type: ss, port: 443, opts: {x: y}}
extra: &extra {port: 80, name: fallback}
proxies:
  - {<<: [*base, *extra], name: first}
  - {name: second, <<: *base, port: 1234}
  - *base
literal: {'<<': value}
...
# trailing comment
`))
	if err != nil {
		t.Fatal(err)
	}
	seq := m.Slice("proxies")
	first, second := seq[0].(*Map), seq[1].(*Map)
	if first.String("name") != "first" || first.String("port") != "443" || second.String("port") != "1234" || m.Map("literal").String("<<") != "value" {
		t.Fatal("merge precedence")
	}
	first.Map("opts").Set("x", "changed")
	if second.Map("opts").String("x") != "y" || seq[2].(*Map).Map("opts").String("x") != "y" {
		t.Fatal("alias shared mutation")
	}
	data, err := Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(data)
	if err != nil || !Equal(m, back) {
		t.Fatalf("round trip: %s %v", data, err)
	}
}

func TestYAMLMarshalLimits(t *testing.T) {
	m := NewMap()
	m.Set("loop", m)
	raw := map[string]any{}
	raw["loop"] = raw
	for _, v := range []any{m, raw} {
		if _, err := Marshal(v); err == nil {
			t.Fatal("accepted output cycle")
		}
	}
	var b outputBuffer
	if _, err := b.Write(make([]byte, maxOutputBytes+1)); err == nil || b.Len() != 0 {
		t.Fatal("output limit not enforced")
	}
}
