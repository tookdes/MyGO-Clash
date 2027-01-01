package enhance

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// Tailnet address ranges: the CGNAT range Tailscale assigns IPv4
// addresses from, and its IPv6 ULA prefix.
const (
	TailnetIPv4 = "100.64.0.0/10"
	TailnetIPv6 = "fd7a:115c:a1e0::/48"
	MagicDNSIP  = "100.100.100.100"
)

// Tailnet describes how the configuration reaches a tailnet.
type Tailnet struct {
	// Mode is "embedded", for the node the core runs, reached through the
	// outbound named ProxyName, or "system", for the Tailscale client
	// installed on the computer, which traffic reaches directly.
	Mode string
	// ProxyName names the outbound of the embedded node.
	ProxyName string
	// Proxy is the outbound's entry in proxies (embedded mode).
	Proxy *yamlx.Map
	// JoinSelector adds the outbound to the first selector group, so that
	// all traffic can go out through an exit node.
	JoinSelector bool
	// Suffixes are the tailnet's MagicDNS domains, e.g. tail1234.ts.net.
	Suffixes []string
	// Routes are subnets peers advertise, which go through the tailnet
	// too (embedded mode, with accepted routes).
	Routes []string
	// Interface is the network interface of the installed client, which
	// the DNS server binds to while TUN binds everything else to the
	// physical interface (system mode).
	Interface string
	// MagicDNS resolves tailnet names through Tailscale's DNS.
	MagicDNS bool
}

// ApplyTailscale routes tailnet traffic and names. It returns notes for
// the log, such as a proxy name the profile already used.
func ApplyTailscale(cfg *yamlx.Map, t Tailnet) []LogEntry {
	routes := []string{TailnetIPv4, TailnetIPv6}
	if t.Mode == "embedded" {
		routes = append(routes, t.Routes...)
	}
	var logs []LogEntry
	for _, raw := range t.Suffixes {
		if _, ok := MeshSuffix(raw); !ok {
			logs = append(logs, LogEntry{"warn", "ignored invalid or public tailnet DNS suffix"})
			break
		}
	}
	return append(logs, applyTailnet(cfg, t, routes)...)
}

func applyTailnet(cfg *yamlx.Map, t Tailnet, routes []string) []LogEntry {
	var logs []LogEntry
	target := "DIRECT"
	if t.Mode == "embedded" {
		if t.ProxyName == "" || t.Proxy == nil {
			return nil
		}
		proxies, groups := ProxyNames(cfg)
		if slices.Contains(proxies, t.ProxyName) || slices.Contains(groups, t.ProxyName) {
			logs = append(logs, LogEntry{"warn", fmt.Sprintf("the profile already has a proxy named %q; the tailnet is not routed", t.ProxyName)})
			return logs
		}
		entry := t.Proxy.Clone()
		entry.SetFirst("name", t.ProxyName)
		cfg.Set("proxies", append(cfg.Slice("proxies"), entry))
		if t.JoinSelector {
			joinFirstSelector(cfg, t.ProxyName)
		}
		target = t.ProxyName
	}

	var rules []any
	for _, s := range suffixes(t) {
		rules = append(rules, "DOMAIN-SUFFIX,"+s+","+target)
	}
	for _, r := range routes {
		p, err := netip.ParsePrefix(r)
		if err != nil || p.Bits() == 0 {
			continue
		}
		kind := "IP-CIDR"
		if p.Addr().Is6() {
			kind = "IP-CIDR6"
		}
		rules = append(rules, kind+","+p.String()+","+target+",no-resolve")
	}
	ApplySeq(cfg, "rules", SeqPatch{Prepend: rules})

	if t.MagicDNS {
		applyTailnetDNS(cfg, t)
	}
	if t.Mode == "system" {
		if tun := cfg.Map("tun"); tun != nil {
			if on, _ := tun.Bool("enable"); on {
				for _, r := range routes {
					addUnique(tun, "route-exclude-address", r)
				}
			}
		}
	}
	return logs
}

// MeshSuffix is shared by standalone and coexistence rules, DNS policies
// and fake-IP filters. Validate before folding descendants into ts.net.
func MeshSuffix(raw string) (string, bool) {
	s := strings.TrimSuffix(raw, ".")
	if !ValidMeshHost(s) {
		return "", false
	}
	s = strings.ToLower(s)
	if s == "ts.net" || s == "et.net" {
		return s, true
	}
	if ascii, err := idna.Lookup.ToASCII(s); err != nil || ascii != s {
		return "", false
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(s); err != nil || strings.Trim(s[strings.LastIndexByte(s, '.')+1:], "0123456789") == "" {
		return "", false
	}
	return s, true
}

func suffixes(t Tailnet) []string {
	out := []string{"ts.net"}
	for _, raw := range t.Suffixes {
		if s, ok := MeshSuffix(raw); ok && !slices.Contains(out, s) && !strings.HasSuffix(s, ".ts.net") {
			out = append(out, s)
		}
	}
	return out
}

func applyTailnetDNS(cfg *yamlx.Map, t Tailnet) {
	dns := cfg.Map("dns")
	if dns == nil {
		return // the core resolves names with the system; Tailscale's own DNS applies
	}
	server := MagicDNSIP
	switch {
	case t.Mode == "embedded":
		server = "ts://" + t.ProxyName
	case t.Interface != "":
		server = MagicDNSIP + "#" + t.Interface
	}
	for _, s := range suffixes(t) {
		meshDNSPolicy(dns, s, server)
	}
	// Tailnet names resolve to their real addresses, which the IP rules
	// route, rather than to fake ones.
	for _, s := range suffixes(t) {
		meshRealIP(dns, "+."+s)
	}
}

func joinFirstSelector(cfg *yamlx.Map, name string) {
	for _, g := range cfg.Slice("proxy-groups") {
		gm, ok := g.(*yamlx.Map)
		if !ok || !isSelector(gm) {
			continue
		}
		members := gm.Slice("proxies")
		for _, m := range members {
			if m == name {
				return
			}
		}
		gm.Set("proxies", append(members, name))
		return
	}
}

func addUnique(m *yamlx.Map, key string, values ...any) {
	list := m.Slice(key)
	for _, v := range values {
		if !slices.ContainsFunc(list, func(e any) bool { return yamlx.Equal(e, v) }) {
			list = append(list, v)
		}
	}
	m.Set(key, list)
}
