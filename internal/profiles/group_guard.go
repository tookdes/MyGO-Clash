package profiles

import (
	"strings"
	"time"

	"github.com/dlclark/regexp2"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// The core uses regexp2 (including lookarounds), with backticks delimiting
// separate expressions. Compile even unused filters: the core uses MustCompile.
func compileFilters(expr string) ([]*regexp2.Regexp, bool) {
	var result []*regexp2.Regexp
	if expr != "" {
		for _, part := range strings.Split(expr, "`") {
			re, err := regexp2.Compile(part, regexp2.None)
			if err != nil {
				return nil, false
			}
			re.MatchTimeout = 100 * time.Millisecond
			result = append(result, re)
		}
	}
	return result, true
}

type groupGuard struct {
	includeAll   bool
	filters      []*regexp2.Regexp
	uncertain    bool // runtime provider could introduce a non-proxy choice
	exclude      []*regexp2.Regexp
	excludeTypes []string
	selected     string
	directFirst  bool
	providers    []string
	cleaned      bool
}

func newGroupGuard(opt outboundgroup.GroupCommonOption) (*groupGuard, bool) {
	filters, ok := compileFilters(opt.Filter)
	if !ok {
		return nil, false
	}
	exclude, ok := compileFilters(opt.ExcludeFilter)
	if !ok {
		return nil, false
	}
	return &groupGuard{
		includeAll:   opt.IncludeAll || opt.IncludeAllProxies,
		filters:      filters,
		exclude:      exclude,
		excludeTypes: strings.Split(opt.ExcludeType, "|"),
		directFirst:  len(opt.Proxies) > 0 && opt.Proxies[0] == "DIRECT",
		providers:    opt.Use,
	}, true
}

// exclude-type compares against AdapterType.String(), not the YAML type.
func adapterKind(kind string) string {
	switch kind {
	case "ss":
		return "Shadowsocks"
	case "ssr":
		return "ShadowsocksR"
	case "select":
		return "Selector"
	}
	return strings.ReplaceAll(kind, "-", "")
}

// Inline names live in a provider, not in the top-level policy namespace.
// Keeping the type and exit proof on the member avoids name collisions.
type groupMember struct {
	name, kind string
	exit       bool
	compatible bool // an explicit or include-all-proxies member
}

// Providers and group multi-filters are stable, filter-first, first name
// wins. The cross-provider reorder keeps unmatched explicit members last.
func selectMembers(in []groupMember, filters []*regexp2.Regexp, keepRest bool) ([]groupMember, bool) {
	if len(filters) == 0 && keepRest {
		return in, true
	}
	seen := map[string]bool{}
	var out []groupMember
	for _, re := range filters {
		for _, p := range in {
			if seen[p.name] {
				continue
			}
			match, err := re.MatchString(p.name)
			if err != nil {
				return nil, false
			}
			if match {
				seen[p.name] = true
				out = append(out, p)
			}
		}
	}
	if keepRest || len(filters) == 0 {
		for _, p := range in {
			if !seen[p.name] {
				seen[p.name] = true
				out = append(out, p)
			}
		}
	}
	return out, true
}

func excludeMembers(in []groupMember, filters []*regexp2.Regexp, types []string) ([]groupMember, bool) {
	out := in[:0]
next:
	for _, p := range in {
		for _, kind := range types {
			if strings.EqualFold(kind, p.kind) {
				continue next
			}
		}
		for _, re := range filters {
			match, err := re.MatchString(p.name)
			if err != nil {
				return nil, false
			}
			if match {
				continue next
			}
		}
		out = append(out, p)
	}
	return out, true
}

// Don't run arbitrary provider transformations to prove an exit. Provider
// exclude-type uses the raw YAML type; group exclude-type uses AdapterType.
func inlineMembers(p *yamlx.Map) ([]groupMember, bool) {
	if field(p, "type") != "inline" {
		return nil, false
	}
	var opt struct {
		Filter   string `provider:"filter,omitempty"`
		Exclude  string `provider:"exclude-filter,omitempty"`
		Types    string `provider:"exclude-type,omitempty"`
		Override struct {
			Prefix      string `provider:"additional-prefix,omitempty"`
			Suffix      string `provider:"additional-suffix,omitempty"`
			Rename      []any  `provider:"proxy-name,omitempty"`
			Expressions []any  `provider:"override-expr,omitempty"`
		} `provider:"override,omitempty"`
	}
	decoder := structure.NewDecoder(structure.Option{TagName: "provider", WeaklyTypedInput: true})
	if decoder.Decode(p.ToStd(), &opt) != nil || len(opt.Override.Rename)+len(opt.Override.Expressions) > 0 {
		return nil, false
	}
	filters, ok := compileFilters(opt.Filter)
	if !ok {
		return nil, false
	}
	exclude, ok := compileFilters(opt.Exclude)
	if !ok {
		return nil, false
	}
	var members []groupMember
	for _, raw := range p.Slice("payload") {
		n, ok := raw.(*yamlx.Map)
		if !ok {
			return nil, false
		}
		name, ok := n.Value("name").(string)
		if !ok {
			continue
		}
		members = append(members, groupMember{name: name, kind: field(n, "type"), exit: !policyAdapter(n)})
	}
	members, ok = excludeMembers(members, exclude, strings.Split(opt.Types, "|"))
	if !ok {
		return nil, false
	}
	members, ok = selectMembers(members, filters, false)
	if !ok || len(members) == 0 {
		return nil, false
	}
	for i := range members {
		members[i].name = opt.Override.Prefix + members[i].name + opt.Override.Suffix
		members[i].kind = adapterKind(members[i].kind)
	}
	return members, true
}

// Positive filters apply to include-all expansion but not to the explicit
// compatible provider. Only infer membership; never copy it to the feed.
func (g *groupGuard) expansion(pool []string) ([]string, bool) {
	if !g.includeAll {
		return nil, true
	}
	if len(g.filters) == 0 {
		return pool, true
	}
	var members []string
	for _, name := range pool {
		for _, re := range g.filters {
			match, err := re.MatchString(name)
			if err != nil {
				return nil, false
			}
			if match {
				members = append(members, name)
				break // duplicates cannot change first/all/selected
			}
		}
	}
	return members, true
}

// Resolve only static members, bottom up. A dynamic provider or the core's
// COMPATIBLE empty fallback is not evidence of a surviving exit.
func safeCleanup(order []string, groups dependencies, guards map[string]*groupGuard, kinds map[string]string, exits map[string]bool, pool []string, providers *yamlx.Map) bool {
	cache := map[string][]groupMember{}
	needed := make(map[string]bool)
	for _, name := range order {
		if guards[name].cleaned || needed[name] {
			for _, child := range groups[name] {
				needed[child] = true
			}
		}
	}
	for i := len(order) - 1; i >= 0; i-- {
		name := order[i]
		guard := guards[name]
		if !guard.cleaned && !needed[name] {
			continue
		}
		extra, ok := guard.expansion(pool)
		if !ok {
			return false
		}
		var members []groupMember
		for _, list := range [][]string{groups[name], extra} {
			for _, member := range list {
				members = append(members, groupMember{name: member, kind: kinds[member], exit: exits[member], compatible: true})
			}
		}
		count := len(guard.providers)
		if len(members) > 0 {
			count++
		}
		for _, id := range guard.providers {
			nodes, seen := cache[id]
			if !seen {
				nodes, _ = inlineMembers(providers.Map(id))
				cache[id] = nodes
			}
			if nodes == nil {
				guard.uncertain = true
				continue
			}
			if len(guard.filters) > 0 {
				nodes, ok = selectMembers(nodes, guard.filters, false)
				if !ok {
					return false
				}
			}
			members = append(members, nodes...)
		}
		if count > 1 && len(guard.filters) > 1 {
			if guard.uncertain {
				// An untouched dynamic child cannot prove a safe exit, but
				// it need not veto a selector with a proven static default.
				if guard.cleaned {
					return false
				}
				exits[name] = false
				continue
			}
			members, ok = selectMembers(members, guard.filters, true)
			if !ok {
				return false
			}
		}
		members, ok = excludeMembers(members, guard.exclude, guard.excludeTypes)
		if !ok {
			return false
		}
		first, hasExit, allExits := groupMember{}, false, !guard.uncertain
		for _, member := range members {
			if first.name == "" || (member.name == guard.selected && first.name != guard.selected) {
				first = member
			}
			hasExit = hasExit || member.exit
			allExits = allExits && member.exit
		}
		if guard.uncertain && (!first.compatible || guard.selected != "" && guard.selected != first.name) {
			first = groupMember{}
		}
		exits[name] = first.exit && (kinds[name] == "Selector" || allExits)
		if guard.cleaned && !exits[name] && !(guard.directFirst && first.compatible && first.name == "DIRECT" && hasExit) {
			return false
		}
	}
	return true
}
