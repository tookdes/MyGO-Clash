package enhance

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// ProxyChain rules only target top-level proxies. Provider members are managed
// by mihomo and can change without a profile reload.
type ProxyChain struct {
	Match, Through   string
	Enabled, Replace bool
	ProfileUID       string // empty for legacy, all-profile rules
}

// ChainCatalog contains only names and dialer relationships. Never retain a
// second copy of a subscription (server addresses, passwords or provider URLs).
type ChainCatalog struct {
	Names     []string
	Original  map[string]string
	Groups    map[string][]string
	Uses      map[string][]string
	Providers map[string]string
	Inline    map[string]map[string]string
}

type ChainReport struct {
	Matched, Protected, Blocked, Applied, Same int
	Missing, Literal                           bool
	Examples                                   []string
}

type ChainPlan struct {
	Catalog ChainCatalog
	Fronts  map[string]string
	Owner   map[string]int // only edges actually changed by a local rule
	Reports []ChainReport  // same indices as the input rules
	Risk    map[string]bool
}

func Dialers(cfg *yamlx.Map) map[string]string {
	out := map[string]string{}
	for _, v := range cfg.Slice("proxies") {
		if p, ok := v.(*yamlx.Map); ok && p.String("dialer-proxy") != "" {
			out[p.String("name")] = p.String("dialer-proxy")
		}
	}
	return out
}

func ChainInventory(cfg *yamlx.Map) ChainCatalog {
	c := ChainCatalog{Original: Dialers(cfg), Groups: map[string][]string{}, Uses: map[string][]string{}, Providers: map[string]string{}, Inline: map[string]map[string]string{}}
	for _, v := range cfg.Slice("proxies") {
		if p, ok := v.(*yamlx.Map); ok && p.String("name") != "" {
			c.Names = append(c.Names, p.String("name"))
		}
	}
	providers := cfg.Map("proxy-providers")
	for _, name := range providers.Keys() {
		p := providers.Map(name)
		front := p.String("dialer-proxy")
		override := p.Map("override")
		if override.Has("dialer-proxy") {
			front = override.String("dialer-proxy")
		}
		c.Providers[name] = front
		for _, v := range p.Slice("payload") {
			n, ok := v.(*yamlx.Map)
			if !ok || n.String("name") == "" {
				continue
			}
			if c.Inline[name] == nil {
				c.Inline[name] = map[string]string{}
			}
			via := front
			if via == "" && !override.Has("dialer-proxy") {
				via = n.String("dialer-proxy")
			}
			c.Inline[name][n.String("name")] = via
		}
	}
	for _, v := range cfg.Slice("proxy-groups") {
		g, ok := v.(*yamlx.Map)
		if !ok {
			continue
		}
		name := g.String("name")
		members := stringNames(g.Slice("proxies"))
		all, _ := g.Bool("include-all")
		if every, _ := g.Bool("include-all-proxies"); all || every {
			// An unsupported filter (e.g. regexp2 lookahead) is treated
			// conservatively: the group could contain any static node.
			filter, err := regexp.Compile(strings.ReplaceAll(g.String("filter"), "`", "|"))
			if err != nil || g.String("filter") == "" {
				if len(members) == 0 {
					members = c.Names
				} else {
					members = append(members, c.Names...)
				}
			} else {
				for _, n := range c.Names {
					if filter.MatchString(n) {
						members = append(members, n)
					}
				}
			}
		}
		if pattern := g.String("exclude-filter"); pattern != "" {
			// Copy before filtering: include-all can share c.Names.
			if re, err := regexp.Compile(strings.ReplaceAll(pattern, "`", "|")); err == nil {
				members = slices.DeleteFunc(slices.Clone(members), re.MatchString)
			}
		}
		if empty := g.String("empty-fallback"); empty != "" {
			members = append(slices.Clip(members), empty)
		}
		c.Groups[name] = members
		if every, _ := g.Bool("include-all-providers"); all || every {
			c.Uses[name] = providers.Keys()
		} else {
			c.Uses[name] = stringNames(g.Slice("use"))
		}
	}
	return c
}

func stringNames(items []any) []string {
	var result []string
	for _, item := range items {
		if s, ok := item.(string); ok {
			result = append(result, s)
		}
	}
	return result
}

// ChainRisks marks every vertex from which any known path can reach a
// cycle, including a path through a selectable (not just selected) member.
// Remove sinks in reverse dependency order, without recursing on user input.
func (c ChainCatalog) ChainRisks(fronts map[string]string) map[string]bool {
	if len(fronts) == 0 && len(c.Providers) == 0 && len(c.Inline) == 0 {
		return nil
	}
	parents := map[string][]string{}
	degree := map[string]int{}
	edge := func(from, to string) {
		if _, group := c.Groups[to]; to == "" || (!group && fronts[to] == "") {
			// A terminal leaf can never lead back to a group. In particular
			// avoid copying every include-all list into the reverse graph.
			return
		}
		degree[from]++
		parents[to] = append(parents[to], from)
	}
	for node, via := range fronts {
		edge(node, via)
	}
	for group, members := range c.Groups {
		for _, member := range members {
			edge(group, member)
		}
		for _, provider := range c.Uses[group] {
			edge(group, c.Providers[provider])
			if c.Providers[provider] == "" {
				seen := map[string]bool{}
				for _, via := range c.Inline[provider] {
					if via != "" && !seen[via] {
						edge(group, via)
						seen[via] = true
					}
				}
			}
		}
	}
	var sinks []string
	for n := range parents {
		if degree[n] == 0 {
			sinks = append(sinks, n)
		}
	}
	for len(sinks) > 0 {
		i := len(sinks) - 1
		n := sinks[i]
		sinks = sinks[:i]
		for _, p := range parents[n] {
			degree[p]--
			if degree[p] == 0 {
				sinks = append(sinks, p)
			}
		}
	}
	risk := map[string]bool{}
	for n, count := range degree {
		if count > 0 {
			risk[n] = true
		}
	}
	return risk
}

// Plan is also the editor's dry run. A global rule cannot authorize replacing
// a different subscription's front. Without consent, leave that edge alone.
func (c ChainCatalog) Plan(uid string, rules []ProxyChain) ChainPlan {
	plan := ChainPlan{Catalog: c, Fronts: maps.Clone(c.Original), Owner: map[string]int{}, Reports: make([]ChainReport, len(rules))}
	if plan.Fronts == nil {
		plan.Fronts = map[string]string{}
	}
	valid := map[string]bool{}
	for _, n := range c.Names {
		valid[n] = true
	}
	for n := range c.Groups {
		valid[n] = true
	}
	// Only overlapping matches need a history. When a later rule closes
	// a loop, the earlier safe choice still takes precedence over the base.
	previous := map[string][]int{}
	for i, rule := range rules {
		if !rule.Enabled || (rule.ProfileUID != "" && rule.ProfileUID != uid) || strings.TrimSpace(rule.Match) == "" {
			continue
		}
		r := &plan.Reports[i]
		r.Missing = !valid[rule.Through]
		re, err := regexp.Compile(rule.Match)
		r.Literal = err != nil
		for _, name := range c.Names {
			if (err == nil && !re.MatchString(name)) || (err != nil && !strings.Contains(name, rule.Match)) {
				continue
			}
			r.Matched++
			if len(r.Examples) < 6 {
				r.Examples = append(r.Examples, name)
			}
			if r.Missing {
				continue
			}
			if name == rule.Through {
				r.Blocked++
				continue
			}
			original := c.Original[name]
			if original != "" && original != rule.Through && !(rule.Replace && rule.ProfileUID != "") {
				r.Protected++
				continue
			}
			plan.Fronts[name] = rule.Through
			if original == rule.Through {
				r.Same++
				delete(plan.Owner, name)
				delete(previous, name)
			} else {
				if old, ok := plan.Owner[name]; ok {
					previous[name] = append(previous[name], old)
				}
				plan.Owner[name] = i
			}
		}
	}
	// Restoring a previous front can reveal another cycle. Each iteration
	// removes at least one local override. Never delete a subscription edge.
	for {
		plan.Risk = c.ChainRisks(plan.Fronts)
		changed := false
		for n, i := range plan.Owner {
			if !plan.Risk[n] {
				continue
			}
			delete(plan.Owner, n)
			if stack := previous[n]; len(stack) > 0 {
				prev := stack[len(stack)-1]
				previous[n] = stack[:len(stack)-1]
				plan.Owner[n] = prev
				plan.Fronts[n] = rules[prev].Through
			} else if prev := c.Original[n]; prev != "" {
				plan.Fronts[n] = prev
			} else {
				delete(plan.Fronts, n)
			}
			plan.Reports[i].Blocked++
			changed = true
		}
		if !changed {
			break
		}
	}
	for _, i := range plan.Owner {
		plan.Reports[i].Applied++
	}
	return plan
}

func ApplyChains(cfg *yamlx.Map, chains []ProxyChain) ChainPlan {
	return ApplyProfileChains(cfg, "", chains)
}

func ApplyProfileChains(cfg *yamlx.Map, uid string, chains []ProxyChain) ChainPlan {
	plan := ChainInventory(cfg).Plan(uid, chains)
	for _, v := range cfg.Slice("proxies") {
		if p, ok := v.(*yamlx.Map); ok {
			n := p.String("name")
			if _, changed := plan.Owner[n]; changed {
				p.Set("dialer-proxy", plan.Fronts[n])
			}
		}
	}
	return plan
}
