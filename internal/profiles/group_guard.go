package profiles

import (
	"strings"
	"time"

	"github.com/dlclark/regexp2"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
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
	reordered    bool
	cleaned      bool
}

func newGroupGuard(opt outboundgroup.GroupCommonOption, uses int) (*groupGuard, bool) {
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
		// Explicit members form a compatible provider. Positive filters
		// skip it, except for multi-filter sorting across providers.
		reordered: uses > 0 && len(filters) > 1,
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

// HTTP and file payloads are not available at admission time. Validated
// inline nodes can prove that an automatic group cannot pick a direct adapter.
func knownProviderExits(providers *yamlx.Map, used []string) bool {
	for _, name := range used {
		p := providers.Map(name)
		if field(p, "type") != "inline" {
			return false
		}
		for _, raw := range p.Slice("payload") {
			if policyAdapter(raw.(*yamlx.Map)) {
				return false
			}
		}
	}
	return true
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
func safeCleanup(order []string, groups dependencies, guards map[string]*groupGuard, kinds map[string]string, exits map[string]bool, pool []string) bool {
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
		first, hasExit, allExits := "", false, !guard.uncertain
		if !guard.reordered {
			extra, ok := guard.expansion(pool)
			if !ok {
				return false
			}
			for _, list := range [][]string{groups[name], extra} {
			members:
				for _, member := range list {
					for _, excluded := range guard.excludeTypes {
						if strings.EqualFold(kinds[member], excluded) {
							continue members
						}
					}
					for _, re := range guard.exclude {
						match, err := re.MatchString(member)
						if err != nil {
							return false
						}
						if match {
							continue members
						}
					}
					if first == "" || member == guard.selected {
						first = member
					}
					hasExit = hasExit || exits[member]
					allExits = allExits && exits[member]
				}
			}
		}
		if guard.uncertain && guard.selected != "" && guard.selected != first {
			first = "" // default might be supplied by a dynamic provider
		}
		// An automatic child can choose a non-first member. Do not
		// promote it as a known exit if that could select DIRECT.
		exits[name] = exits[first] && (kinds[name] == "Selector" || allExits)
		if guard.cleaned && !exits[name] && !(guard.directFirst && first == "DIRECT" && hasExit) {
			return false
		}
	}
	return true
}
