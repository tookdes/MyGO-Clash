package app

import (
	"maps"
	"slices"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

// Provider names are namespaces: two providers may publish the same node,
// and neither should shadow a static node with that name.
type chainKey struct{ provider, name string }
type chainNode struct {
	via, now       string
	group, dynamic bool
}
type chainRow struct {
	key                   chainKey
	via, original, source string
	path, groups, issue   string
	editable              bool
}

type chainSnapshot struct {
	runtime *profiles.Runtime
	nodes   map[chainKey]chainNode
	catalog enhance.ChainCatalog
	rows    []chainRow
	live    bool
}

func makeChainSnapshot(rt *profiles.Runtime, all map[string]coreapi.Proxy, providers map[string]coreapi.ProxyProvider) *chainSnapshot {
	s := &chainSnapshot{runtime: rt, nodes: make(map[chainKey]chainNode), live: all != nil && providers != nil}
	if rt == nil {
		return s
	}
	plan := rt.Chains
	c := plan.Catalog
	// Use new maps for dynamic provider edges. Never mutate the runtime
	// shared by other views or persist a provider snapshot in settings.
	c.Inline = maps.Clone(c.Inline)
	if c.Inline == nil {
		c.Inline = map[string]map[string]string{}
	}
	static := map[string]bool{}
	for _, n := range c.Names {
		static[n] = true
		s.nodes[chainKey{"", n}] = chainNode{via: plan.Fronts[n]}
	}
	for g := range c.Groups {
		s.nodes[chainKey{"", g}] = chainNode{group: true}
	}
	for _, n := range enhance.BuiltinPolicies {
		s.nodes[chainKey{"", n}] = chainNode{}
	}
	for name, p := range all {
		_, group := c.Groups[name]
		if p.ProviderName != "" && !static[name] && !group {
			continue
		}
		s.nodes[chainKey{"", name}] = chainNode{via: p.DialerProxy, now: p.Now, group: group || len(p.All) > 0 || p.Now != "", dynamic: p.Type == "LoadBalance"}
	}
	for name, p := range providers {
		if p.VehicleType == "Compatible" {
			continue
		}
		members := map[string]string{}
		for _, node := range p.Proxies {
			if node.Name != "" {
				members[node.Name] = node.DialerProxy
			}
		}
		// An empty live provider is authoritative too: a filter can remove
		// every member of an inline payload. Do not resurrect those nodes.
		c.Inline[name] = members
	}
	for provider, members := range c.Inline {
		for name, via := range members {
			s.nodes[chainKey{provider, name}] = chainNode{via: via}
		}
	}
	s.catalog = c
	risk := plan.Risk
	if len(providers) > 0 {
		risk = c.ChainRisks(plan.Fronts)
	}
	for k, node := range s.nodes {
		if node.group {
			continue
		}
		via := node.via
		r := chainRow{key: k, via: via, editable: k.provider == "" && static[k.name]}
		if k.provider != "" {
			r.source = "chainProvider"
			if expected := c.Providers[k.provider]; expected != "" && expected != via {
				r.original = expected
			}
			if len(providers[k.provider].Proxies) == 0 {
				r.issue = "chainPending"
			}
		} else {
			base := c.Original[k.name]
			_, local := plan.Owner[k.name]
			switch {
			case via != plan.Fronts[k.name]:
				r.source = "chainRuntime"
				r.original = plan.Fronts[k.name]
			case local:
				r.source = "chainLocal"
				r.original = base
				if base != "" {
					r.source = "chainOverride"
				}
			case via != "" && rt.SubscriptionFronts[k.name] == via:
				r.source = "chainProfile"
			default:
				r.source = "chainRuntime"
				r.original = rt.SubscriptionFronts[k.name]
			}
		}
		if via == "" {
			if r.original == "" {
				continue
			}
			r.issue = "chainUnknown"
		} else {
			path, groups, issue := s.resolveWith(k, nil)
			r.path, r.groups = path, groups
			if issue != "" {
				r.issue = issue
			} else if risk[via] {
				r.issue = "chainRisk"
			}
		}
		s.rows = append(s.rows, r)
	}
	// A provider may still be loading or contain no nodes. Keep the
	// declaration visible, but do not present it as a working connection.
	for name, via := range c.Providers {
		if via != "" && len(c.Inline[name]) == 0 {
			s.rows = append(s.rows, chainRow{key: chainKey{name, ""}, source: "chainProvider", via: via, issue: "chainPending"})
		}
	}
	slices.SortFunc(s.rows, func(a, b chainRow) int {
		if d := strings.Compare(a.key.provider, b.key.provider); d != 0 {
			return d
		}
		return strings.Compare(a.key.name, b.key.name)
	})
	return s
}

func (s *chainSnapshot) selection(group, name string) (chainKey, bool) {
	key := chainKey{"", name}
	found := false
	for _, provider := range s.catalog.Uses[group] {
		candidate := chainKey{provider, name}
		if _, ok := s.nodes[candidate]; !ok {
			continue
		}
		if found || slices.Contains(s.catalog.Groups[group], name) {
			return chainKey{}, false
		}
		key, found = candidate, true
	}
	if !found && len(s.catalog.Uses[group]) != 0 && !slices.Contains(s.catalog.Groups[group], name) {
		// A missing provider member is not a same-named top-level proxy.
		if _, exists := s.nodes[key]; exists && !slices.Contains(enhance.BuiltinPolicies, name) {
			return chainKey{}, false
		}
	}
	return key, true
}

// Resolve outward from the exit, then reverse only the physical hops. A
// selector is a decision, not another network hop. Unknown is not DIRECT.
func (s *chainSnapshot) resolveWith(start chainKey, preview map[string]string) (string, string, string) {
	var hops, groups []string
	seen := map[chainKey]bool{}
	k := start
	for {
		if seen[k] {
			return "", strings.Join(groups, " · "), "chainCycle"
		}
		if len(seen) >= 64 {
			return "", strings.Join(groups, " · "), "chainUnknown"
		}
		seen[k] = true
		node, ok := s.nodes[k]
		if !ok {
			return "", strings.Join(groups, " · "), "chainMissing"
		}
		if node.group {
			if node.dynamic {
				return "", strings.Join(append(groups, k.name), " · "), "chainDynamic"
			}
			if node.now == "" {
				return "", strings.Join(append(groups, k.name), " · "), "chainUnknown"
			}
			groups = append(groups, k.name+" → "+node.now)
			k, ok = s.selection(k.name, node.now)
			if !ok {
				return "", strings.Join(groups, " · "), "chainUnknown"
			}
			continue
		}
		if preview == nil && node.via == "" && ((k.provider == "" && s.runtime.Chains.Fronts[k.name] != "") || (k.provider != "" && s.catalog.Providers[k.provider] != "")) {
			return "", strings.Join(groups, " · "), "chainUnknown"
		}
		hops = append(hops, k.name)
		if preview != nil && k.provider == "" {
			node.via = preview[k.name]
		}
		if node.via == "" {
			break
		}
		k = chainKey{"", node.via}
	}
	slices.Reverse(hops)
	return strings.Join(hops, " → "), strings.Join(groups, " · "), ""
}

func (r chainRow) matches(q string) bool {
	if q == "" {
		return true
	}
	for _, s := range []string{r.key.name, r.key.provider, r.via, r.original, r.path, r.groups} {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}
