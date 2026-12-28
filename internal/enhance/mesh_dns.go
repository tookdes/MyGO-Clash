package enhance

import (
	"regexp"
	"strings"

	"github.com/metacubex/mihomo/component/trie"
	mihomo "github.com/metacubex/mihomo/config"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// meshRealIP gives an exact host or a +.suffix priority over existing
// filters. In rule mode a bare domain is invalid, even after a MATCH.
func meshRealIP(dns *yamlx.Map, pattern string) {
	if dns == nil {
		return
	}
	if mode := dns.String("enhanced-mode"); mode != "" && !strings.EqualFold(mode, "fake-ip") {
		return
	}
	const key = "fake-ip-filter"
	mode := strings.ToLower(dns.String("fake-ip-filter-mode"))
	filters := dns.Slice(key)
	if !dns.Has(key) && mode != "rule" {
		// Supplying the first explicit filter replaces mihomo's defaults.
		filters = strList(mihomo.DefaultRawConfig().DNS.FakeIPFilter)
	}
	switch mode {
	case "whitelist":
		// A whitelist grants fake IPs. Convert its positive matches and
		// default action, rather than removing an overlapping wildcard and
		// changing the DNS behavior of unrelated hosts.
		rules, ok := whitelistRules(filters)
		if !ok {
			return // leave malformed patterns for mihomo's own diagnostic
		}
		filters = rules
		dns.Set("fake-ip-filter-mode", "rule")
	case "rule":
	default:
		dns.Set(key, filters)
		addUnique(dns, key, pattern)
		return
	}
	rule := "DOMAIN," + pattern + ",real-ip"
	if suffix, ok := strings.CutPrefix(pattern, "+."); ok {
		rule = "DOMAIN-SUFFIX," + suffix + ",real-ip"
	}
	if len(filters) == 0 || filters[0] != rule {
		dns.Set(key, append([]any{rule}, filters...))
	}
}

func whitelistRules(filters []any) ([]any, bool) {
	rules := make([]any, 0, len(filters)+1)
	for _, item := range filters {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		kind, payload, _ := strings.Cut(s, ":")
		if typ := strings.ToUpper(kind); (typ == "GEOSITE" || typ == "RULE-SET") && payload != "" {
			// As in mihomo's parseDomain, one entry can name several sets.
			payload, _, _ = strings.Cut(payload, ":")
			for name := range strings.SplitSeq(payload, ",") {
				rules = append(rules, typ+","+name+",fake-ip")
			}
			continue
		}
		if _, err := trie.ValidAndSplitDomain(s); err != nil {
			return nil, false
		}
		base, plus := strings.CutPrefix(s, "+.")
		switch {
		case strings.ContainsAny(base, "*,") || strings.HasPrefix(base, "."):
			// '*' matches one label, '.example' only descendants, and
			// '+.example' also matches the apex. DOMAIN-WILDCARD's glob
			// would let a single '*' cross multiple labels.
			prefix := "^"
			if plus {
				prefix += `(?:[^.]+\.)*`
			} else if strings.HasPrefix(base, ".") {
				prefix += `(?:[^.]+\.)+`
				base = base[1:]
			}
			expr := strings.ReplaceAll(regexp.QuoteMeta(base), `\*`, `[^.]+`)
			rules = append(rules, "DOMAIN-REGEX,"+prefix+expr+"$,fake-ip")
		case plus:
			rules = append(rules, "DOMAIN-SUFFIX,"+base+",fake-ip")
		default:
			rules = append(rules, "DOMAIN,"+base+",fake-ip")
		}
	}
	return append(rules, "MATCH,real-ip"), true
}
