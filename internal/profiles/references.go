package profiles

import (
	"net/netip"
	"strings"

	rule "github.com/metacubex/mihomo/rules/common"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// Validate forward references and reject cycles without recursive walks on
// subscription-controlled graphs. Leaves need not be groups themselves.
type dependencies map[string][]string

func (d dependencies) valid(names map[string]bool) bool {
	_, ok := d.order(names)
	return ok
}

// Parents precede their dependencies. Walk backwards to resolve child exits.
func (d dependencies) order(names map[string]bool) ([]string, bool) {
	incoming := make(map[string]int, len(d))
	for _, targets := range d {
		for _, target := range targets {
			if !names[target] {
				return nil, false
			}
			if _, internal := d[target]; internal {
				incoming[target]++
			}
		}
	}
	var ready []string
	for name := range d {
		if incoming[name] == 0 {
			ready = append(ready, name)
		}
	}
	for i := 0; i < len(ready); i++ {
		for _, target := range d[ready[i]] {
			if incoming[target] > 0 {
				incoming[target]--
				if incoming[target] == 0 {
					ready = append(ready, target)
				}
			}
		}
	}
	return ready, len(ready) == len(d)
}

// Only the effective top-level rules count. A MATCH in a sub-rule does
// not cover other traffic, and PASS continues scanning. Node feeds have
// no routing policy of their own: keep local quick rules and fail closed
// for unmatched traffic instead of choosing an arbitrary exit or DIRECT.
func guardRemoteRules(cfg *yamlx.Map, source *groupMembers) bool {
	mode := cfg.String("mode")
	// Mode can be patched without reloading the YAML. A later switch to
	// rule mode must not silently expose a feed loaded in global/direct.
	ruleMode := !strings.EqualFold(mode, "global") && !strings.EqualFold(mode, "direct")
	rules := cfg.Slice("rules")
	pass := false
	for _, raw := range rules {
		kind, _, target, _ := rule.ParseRulePayload(raw.(string), true)
		if kind == "MATCH" {
			if target != "PASS" && target != "PASS-RULE" {
				return true
			}
			pass = true
		}
	}
	if ruleMode && (pass || source != nil && source.hadRules || source == nil && cfg.Has("rules")) {
		return false
	}
	cfg.Set("rules", append(rules, "MATCH,REJECT"))
	return true
}

func validRules(cfg *yamlx.Map, policies map[string]bool) bool {
	providers, subs := cfg.Map("rule-providers"), cfg.Map("sub-rules")
	if providers == nil && cfg.Value("rule-providers") != nil || subs == nil && cfg.Value("sub-rules") != nil {
		return false
	}
	names := map[string]bool{}
	deps := dependencies{}
	check := func(name string, rules []any) bool {
		for _, raw := range rules {
			s, ok := raw.(string)
			if !ok {
				return false
			}
			// Use the core's tokenizer: regexes and logical expressions can
			// contain commas, and no-resolve/src follow the target.
			kind, payload, target, _ := rule.ParseRulePayload(s, true)
			if kind == "SUB-RULE" {
				if !subs.Has(target) {
					return false
				}
				if name != "" {
					deps[name] = append(deps[name], target)
				}
			} else if !policies[target] {
				return false
			}
			if !validCondition(kind, payload, providers, 0) {
				return false
			}
		}
		return true
	}
	for _, name := range subs.Keys() {
		list, ok := subs.Value(name).([]any)
		if name == "" || !ok || !check(name, list) {
			return false
		}
		names[name] = true
	}
	return deps.valid(names) && check("", cfg.Slice("rules"))
}

// Only inspect references. Constructing rules can initialize GeoData.
func validCondition(kind, payload string, providers *yamlx.Map, depth int) bool {
	if kind == "MATCH" {
		return depth == 0
	}
	if payload == "" || depth > 64 {
		return false
	}
	switch kind {
	case "RULE-SET":
		return providers.Map(payload) != nil
	case "SUB-RULE", "NOT", "AND", "OR":
		if kind == "SUB-RULE" {
			if depth != 0 {
				return false
			}
		} else {
			if len(payload) < 2 || payload[0] != '(' || payload[len(payload)-1] != ')' {
				return false
			}
			// mihomo skips a pair only if it encloses the entire list.
			// (A),(B) and ((A),(B)) therefore have the same children.
			level := 0
			for i, ch := range payload {
				switch ch {
				case '(':
					level++
				case ')':
					level--
				}
				if level == 0 {
					if i == len(payload)-1 {
						payload = payload[1:i]
					}
					break
				}
			}
		}
		count, level, start := 0, 0, 0
		for i, ch := range payload {
			switch ch {
			case '(':
				if level == 0 {
					start = i + 1
				}
				level++
			case ')':
				level--
				if level < 0 {
					return false
				}
				if level == 0 {
					tp, sub, _, _ := rule.ParseRulePayload(payload[start:i], false)
					if !validCondition(tp, sub, providers, depth+1) {
						return false
					}
					count++
				}
			}
		}
		return level == 0 && count > 0 && (count == 1 || kind == "AND" || kind == "OR")
	case "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR":
		_, err := netip.ParsePrefix(payload)
		return err == nil
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
		"GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN", "IP-SUFFIX", "SRC-IP-SUFFIX",
		"SRC-PORT", "DST-PORT", "IN-PORT", "DSCP", "NETWORK", "UID", "IN-TYPE", "IN-USER", "IN-NAME", "REMATCH-NAME",
		"PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX", "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD":
		return true
	default:
		return false
	}
}
