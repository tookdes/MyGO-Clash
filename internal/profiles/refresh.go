package profiles

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

var errInvalidSubscription = errors.New("invalid subscription configuration")

// A remote source must supply real exits even when a local extension can
// supply its own. Cross-references, however, need the effective name space.
func validateSource(cfg *yamlx.Map) error {
	bad := errInvalidSubscription
	for _, key := range []string{"proxies", "proxy-groups", "rules"} {
		if v := cfg.Value(key); v != nil {
			if _, ok := v.([]any); !ok {
				return bad
			}
		}
	}
	for _, v := range cfg.Slice("rules") {
		if rule, ok := v.(string); !ok || !strings.Contains(rule, ",") {
			return bad
		}
	}
	for _, raw := range cfg.Slice("proxy-groups") {
		g, _ := raw.(*yamlx.Map)
		if !groupFields.unique(g, false) {
			return bad
		}
	}
	if rules := cfg.Map("rule-providers"); rules != nil {
		for _, name := range rules.Keys() {
			if !ruleProviderFields.unique(rules.Map(name), false) {
				return bad
			}
		}
	}
	hasExit, valid := subscriptionNodes(cfg.Slice("proxies"))
	if !valid {
		return bad
	}
	providers := cfg.Map("proxy-providers")
	if providers == nil && cfg.Value("proxy-providers") != nil {
		return bad
	}
	decoder := structure.NewDecoder(structure.Option{TagName: "provider", WeaklyTypedInput: true})
	for _, key := range providers.Keys() {
		p := providers.Map(key)
		if p == nil || strings.TrimSpace(key) == "" || key == provider.ReservedName || !proxyProviderFields.unique(p, false) {
			return bad
		}
		var opt struct {
			Filter        string `provider:"filter,omitempty"`
			ExcludeFilter string `provider:"exclude-filter,omitempty"`
		}
		if decoder.Decode(p.ToStd(), &opt) != nil {
			return bad
		}
		if _, ok := compileFilters(opt.Filter); !ok {
			return bad
		}
		if _, ok := compileFilters(opt.ExcludeFilter); !ok {
			return bad
		}
		switch field(p, "type") {
		case "http":
			u, err := url.Parse(field(p, "url"))
			if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
				return bad
			}
			hasExit = true
		case "file":
			if field(p, "path") == "" {
				return bad
			}
			hasExit = true
		case "inline":
			found, ok := subscriptionNodes(p.Slice("payload"))
			if !ok || len(p.Slice("payload")) == 0 {
				return bad
			}
			hasExit = hasExit || found
		default:
			return bad
		}
	}
	if !hasExit {
		return errors.New("subscription contains no proxy nodes or providers")
	}
	return nil
}

type groupMembers struct {
	members  map[[2]string]bool
	hadRules bool
	stored   bool // legacy inputs can predate strict candidate admission
}

// Snapshot before merge/script can change the source lists in place. A
// dangling reference supplied by the subscription itself is never optional.
func sourceMembers(cfg *yamlx.Map) *groupMembers {
	members := map[[2]string]bool{}
	for _, raw := range cfg.Slice("proxy-groups") {
		g, _ := raw.(*yamlx.Map)
		for _, key := range g.Keys() {
			if strings.EqualFold(key, "proxies") {
				for _, v := range g.Slice(key) {
					members[[2]string{g.String("name"), nodeName(v)}] = true
				}
			}
		}
	}
	return &groupMembers{members: members, hadRules: len(cfg.Slice("rules")) > 0}
}

func validateRefresh(cfg *yamlx.Map) error {
	return validateEffective(cfg, nil, nil)
}

// Decode options, not adapters: constructing a live mihomo configuration
// here could download providers, load GeoData or change process globals.
func validateEffective(cfg *yamlx.Map, source *groupMembers, warn func(enhance.LogEntry)) error {
	bad := errInvalidSubscription
	if err := validateSource(cfg); err != nil {
		return err
	}
	names := make(map[string]bool)
	kinds := make(map[string]string)
	for _, name := range enhance.BuiltinPolicies {
		names[name] = true
		kinds[name] = adapterKind(name)
	}
	dialers := dependencies{}
	exits := map[string]bool{}
	var pool []string
	for _, raw := range cfg.Slice("proxies") {
		p := raw.(*yamlx.Map) // checked by subscriptionNodes
		name := nodeName(p.Value("name"))
		// A custom GLOBAL group is supported; a node would be silently
		// overwritten by the synthetic selector.
		if names[name] || name == "GLOBAL" {
			return bad
		}
		names[name] = true
		kinds[name] = adapterKind(field(p, "type"))
		exits[name] = !policyAdapter(p)
		pool = append(pool, name)
		for _, key := range p.Keys() {
			if strings.EqualFold(structure.DefaultKeyReplacer.Replace(key), "dialer-proxy") && p.String(key) != "" {
				dialers[name] = []string{p.String(key)}
			}
		}
	}
	providers := cfg.Map("proxy-providers")
	groups := dependencies{}
	guards := map[string]*groupGuard{}
	cleaned := false
	decoder := structure.NewDecoder(structure.Option{TagName: "group", WeaklyTypedInput: true})
	for _, raw := range cfg.Slice("proxy-groups") {
		g, _ := raw.(*yamlx.Map)
		var opt outboundgroup.GroupCommonOption
		if field(g, "name") == "" {
			return bad
		}
		mapping := g.ToStd()
		if decoder.Decode(mapping, &opt) != nil || names[opt.Name] {
			return bad
		}
		if _, duplicate := groups[opt.Name]; duplicate {
			return bad
		}
		switch opt.Type {
		case "select", "url-test", "fallback", "load-balance":
		default:
			return bad
		}
		// Include-all-providers replaces use. Include-all-proxies may
		// legitimately match zero nodes and use its guarded fallback.
		uses := len(opt.Use)
		if opt.IncludeAll || opt.IncludeAllProviders {
			uses = providers.Len()
		} else {
			for _, name := range opt.Use {
				if !providers.Has(name) {
					return bad
				}
			}
		}
		if len(opt.Proxies) == 0 && uses == 0 && !opt.IncludeAll && !opt.IncludeAllProxies {
			return bad
		}
		if len(opt.Proxies) > 0 && providers.Has(opt.Name) || opt.EmptyFallback != "" && !names[opt.EmptyFallback] {
			return bad
		}
		guard, ok := newGroupGuard(opt, uses)
		if !ok {
			return bad
		}
		if uses != 0 {
			used := opt.Use
			if opt.IncludeAll || opt.IncludeAllProviders {
				used = providers.Keys()
			}
			guard.uncertain = !knownProviderExits(providers, used)
		}
		if opt.Type == "select" {
			var selector outboundgroup.SelectorOption
			if decoder.Decode(mapping, &selector) != nil {
				return bad
			}
			guard.selected = selector.DefaultSelected
		}
		guards[opt.Name] = guard
		kinds[opt.Name] = adapterKind(opt.Type)
		groups[opt.Name] = opt.Proxies
	}
	for name := range groups {
		names[name] = true
	}
	if source != nil {
		inline := map[string]bool{}
		for _, key := range providers.Keys() {
			p := providers.Map(key)
			if field(p, "type") == "inline" {
				for _, node := range p.Slice("payload") {
					inline[nodeName(node.(*yamlx.Map).Value("name"))] = true
				}
			}
		}
		for _, raw := range cfg.Slice("proxy-groups") {
			g := raw.(*yamlx.Map)
			name := g.String("name")
			members := groups[name]
			memberKey := "proxies"
			for _, key := range g.Keys() {
				if strings.EqualFold(key, memberKey) {
					memberKey = key
					break
				}
			}
			values := g.Slice(memberKey)
			kept := members[:0]
			for i, member := range members {
				if names[member] {
					kept = append(kept, member)
					continue
				}
				if member == "" || inline[member] || source.members[[2]string{name, member}] || len(values) != len(members) || nodeName(values[i]) != member {
					return bad
				}
				if warn != nil {
					warn(enhance.LogEntry{Level: "warn", Message: fmt.Sprintf("group %q lists the missing proxy %q", name, member)})
				}
			}
			if len(kept) != len(members) {
				cleaned = true
				guards[name].cleaned = true
				groups[name] = kept
				list := make([]any, len(kept))
				for i, member := range kept {
					list[i] = member
				}
				g.Set(memberKey, list)
			}
		}
	}
	order, ok := groups.order(names)
	if !ok {
		return bad
	}
	if cleaned {
		// Match mihomo's AllProxies, not group declaration or map order.
		slices.Sort(pool)
		if !safeCleanup(order, groups, guards, kinds, exits, pool) {
			return bad
		}
	}
	// The synthetic GLOBAL is constructed after groups, before rules.
	names["GLOBAL"] = true
	if !dialers.valid(names) || !validRules(cfg, names) || !guardRemoteRules(cfg, source) {
		return bad
	}
	return nil
}

func field(p *yamlx.Map, key string) string {
	s, _ := p.Value(key).(string)
	if key == "type" {
		return s // mihomo dispatches on the exact spelling
	}
	return strings.TrimSpace(s)
}

// mihomo weakly decodes adapter names and references, but checks group
// names as strings before decoding the group.
func nodeName(v any) string {
	switch n := v.(type) {
	case string:
		if strings.TrimSpace(n) != "" {
			return n
		}
	case int, int64, uint64:
		return fmt.Sprint(n)
	case float64:
		return strconv.FormatFloat(n, 'E', -1, 64)
	}
	return ""
}

func policyAdapter(p *yamlx.Map) bool {
	switch field(p, "type") {
	case "direct", "reject", "rematch", "dns":
		return true
	}
	return false
}

func subscriptionNodes(nodes []any) (hasExit, valid bool) {
	for _, v := range nodes {
		p, _ := v.(*yamlx.Map)
		if p == nil || nodeName(p.Value("name")) == "" || !proxyFields[field(p, "type")].unique(p, true) {
			return false, false
		}
		// Mirror mihomo's adapter types without constructing live adapters.
		if policyAdapter(p) {
			continue
		}
		switch field(p, "type") {
		case "tailscale", "zerotier", "easytier":
			hasExit = true
			continue
		case "ss", "ssr", "socks5", "http", "vmess", "vless", "snell", "trojan", "hysteria", "hysteria2", "tuic", "shadowquic", "gost-relay", "ssh", "mieru", "anytls", "sudoku", "masque", "trusttunnel", "naive", "openvpn":
			// Server and port checked below.
		case "wireguard":
			if len(p.Slice("peers")) > 0 {
				for _, peer := range p.Slice("peers") {
					m, _ := peer.(*yamlx.Map)
					if m == nil || !validEndpoint(m) {
						return false, false
					}
				}
				hasExit = true
				continue
			}
		default:
			return false, false
		}
		if !validEndpoint(p) {
			return false, false
		}
		hasExit = true
	}
	return hasExit, true
}

func validEndpoint(p *yamlx.Map) bool {
	if field(p, "server") == "" {
		return false
	}
	port, ok := p.Int("port")
	if p.Has("port") && (!ok || port < 0 || port > 65535) {
		return false
	}
	if (field(p, "type") == "hysteria2" || field(p, "type") == "hysteria") && p.Has("ports") {
		ports := p.Value("ports")
		switch ports.(type) {
		case string, int, int64, uint64:
		default:
			return false
		}
		var ranges utils.IntRanges[uint16]
		var err error
		if field(p, "type") == "hysteria" {
			// v1's comma-separated hopping list has no v2 range count limit.
			ranges, err = utils.NewUnsignedRangesFromList[uint16](strings.Split(fmt.Sprint(ports), ","))
		} else {
			ranges, err = utils.NewUnsignedRanges[uint16](fmt.Sprint(ports))
		}
		if err != nil || len(ranges) == 0 {
			return err == nil && port > 0
		}
		return !ranges.Check(0)
	}
	if field(p, "type") == "mieru" && field(p, "port-range") != "" {
		lo, hi, _ := strings.Cut(field(p, "port-range"), "-")
		a, errA := strconv.ParseUint(lo, 10, 16)
		b, errB := strconv.ParseUint(hi, 10, 16)
		return port == 0 && errA == nil && errB == nil && a > 0 && a <= b
	}
	return port > 0
}
