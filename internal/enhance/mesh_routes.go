package enhance

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/easynet"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
	"go4.org/netipx"
)

// Only derived network information, never config.toml, enters the rules.
type EasyTier struct {
	Mode, Zone, Priority string
	NativePrefix         string
	Routes               []string
	PeerHosts            []string
	MagicHosts           map[string]netip.Addr // peer names learned from this network only
	// A non-nil list holds stable endpoint exclusions. Learned routes need
	// an extra exclusion only where the generated TUN would outrank them.
	TunExclusions []string
	MagicDNS      bool
}

// A process-local name prevents a profile's EasyTier outbound from claiming
// the resolver slot. The GUI passes the same name over private IPC.
var MeshDNSName = "mygo-" + strings.ToLower(rand.Text())

// MeshDNSHosts includes only peers covered by effective EasyTier routes,
// after route budgets and Tailscale priority have been applied.
func MeshDNSHosts(t *Tailnet, e EasyTier) (map[string]netip.Addr, error) {
	_, routes, err := MeshPrefixes(t, e)
	if err != nil {
		return nil, err
	}
	allowed, err := meshSet(routes)
	if err != nil {
		return nil, err
	}
	hosts := make(map[string]netip.Addr)
	for name, ip := range e.MagicHosts {
		if easynet.IsOverlayIPv4(ip) && allowed.Contains(ip) && ValidMeshHost(name) && strings.HasSuffix(name, ".et.net") {
			hosts[name] = ip
		}
	}
	return hosts, nil
}

var ErrMeshConflict = errors.New("network routes overlap")

func meshSet(raw []string) (*netipx.IPSet, error) {
	var b netipx.IPSetBuilder
	for _, s := range raw {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() == 0 || !p.Masked().Addr().IsGlobalUnicast() {
			return nil, fmt.Errorf("invalid mesh route %q", s)
		}
		b.AddPrefix(p)
	}
	return b.IPSet()
}

// Subtract only the intersection. Dropping e.g. a /10 when a single
// EasyTier /32 wins would silently send the rest of the tailnet elsewhere.
func MeshPrefixes(t *Tailnet, e EasyTier) (ts, et []string, err error) {
	var raw []string
	if t != nil {
		raw = []string{TailnetIPv4, TailnetIPv6}
		for _, s := range t.Routes {
			if p, err := netip.ParsePrefix(s); err == nil && p.Bits() > 0 && p.Masked().Addr().IsGlobalUnicast() {
				raw = append(raw, s)
			}
		}
	}
	a, err := meshSet(raw)
	if err != nil {
		return nil, nil, err
	}
	b, err := meshSet(e.Routes)
	if err != nil {
		return nil, nil, err
	}
	if a.Overlaps(b) {
		if e.NativePrefix != "" {
			if p, err := netip.ParsePrefix(e.NativePrefix); err != nil || a.OverlapsPrefix(p) {
				return nil, nil, fmt.Errorf("%w: Tailscale / EasyTier native TUN (%s)", ErrMeshConflict, e.NativePrefix)
			}
		}
		var rest netipx.IPSetBuilder
		switch e.Priority {
		case "easytier":
			rest.AddSet(a)
			rest.RemoveSet(b)
			a, err = rest.IPSet()
		case "tailscale":
			rest.AddSet(b)
			rest.RemoveSet(a)
			b, err = rest.IPSet()
		default:
			for _, p := range b.Prefixes() {
				if a.OverlapsPrefix(p) {
					return nil, nil, fmt.Errorf("%w: Tailscale / EasyTier (%s)", ErrMeshConflict, p)
				}
			}
		}
		if err != nil {
			return nil, nil, err
		}
	}
	for _, p := range a.Prefixes() {
		ts = append(ts, p.String())
	}
	for _, p := range b.Prefixes() {
		et = append(et, p.String())
	}
	return ts, et, nil
}

// ValidMeshHost accepts only DNS labels safe in both rule fields and DNS
// patterns. In particular, commas and wildcard operators are not data.
func ValidMeshHost(host string) bool {
	if len(host) > 253 {
		return false
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return false
	}
	letter := false
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
				letter = true
			case r == '-' || r >= '0' && r <= '9':
			default:
				return false
			}
		}
	}
	return letter
}

func ApplyMesh(cfg *yamlx.Map, t *Tailnet, e EasyTier) ([]LogEntry, error) {
	for _, h := range e.PeerHosts {
		if !ValidMeshHost(h) {
			return nil, errors.New("invalid EasyTier peer host")
		}
	}
	if e.Zone == "" {
		e.Zone = "et.net"
	}
	if e.MagicDNS {
		zone, ok := MeshSuffix(e.Zone)
		if !ok {
			return nil, errors.New("invalid EasyTier DNS zone")
		}
		e.Zone = zone
	}
	if t != nil {
		for _, s := range t.Suffixes {
			if _, ok := MeshSuffix(s); !ok {
				return nil, errors.New("invalid tailnet DNS suffix")
			}
		}
	}
	ts, et, err := MeshPrefixes(t, e)
	if err != nil {
		return nil, err
	}
	// A new exclusion tears down the live TUN. Keep the fixed set separate
	// from learned CIDRs: otherwise two /24s may merge, or a system
	// tailnet exclusion may be split merely because a peer joined.
	// app.inputs enables auto-redirect on Linux only. nftables must
	// exclude the whole effective set, not only the fixed peer endpoints.
	tun := cfg.Map("tun")
	redirect, _ := tun.Bool("auto-redirect")
	stable := e.TunExclusions != nil && !redirect
	exclusions := et
	if stable {
		fixed := e
		fixed.Routes, fixed.NativePrefix = e.TunExclusions, ""
		var fixedTS []string
		fixedTS, exclusions, err = MeshPrefixes(t, fixed)
		if err != nil {
			return nil, err
		}
		if t != nil && t.Mode == "system" {
			// Both use OS routes. Their union is excluded regardless of
			// which network wins the overlapping DIRECT rule.
			ts = fixedTS
		}
	}
	if t != nil {
		if e.MagicDNS {
			for _, s := range suffixes(*t) {
				if s == e.Zone || strings.HasSuffix(e.Zone, "."+s) || strings.HasSuffix(s, "."+e.Zone) {
					return nil, fmt.Errorf("%w: DNS %s / %s", ErrMeshConflict, s, e.Zone)
				}
			}
		}
		if notes := applyTailnet(cfg, *t, ts); len(notes) > 0 {
			return nil, errors.New(notes[0].Message)
		}
	}
	// EasyTier runs its own OS TUN, so its traffic goes DIRECT.
	target := "DIRECT"
	var rules []any
	for _, h := range e.PeerHosts {
		rules = append(rules, "DOMAIN,"+h+","+target)
		meshRealIP(cfg.Map("dns"), h)
	}
	if e.MagicDNS {
		rules = append(rules, "DOMAIN-SUFFIX,"+e.Zone+","+target)
		if d := cfg.Map("dns"); d != nil {
			// The local resolver is authoritative even with use-hosts off or
			// before the first peer list arrives. No public fallback.
			meshDNSPolicy(d, e.Zone, "et://"+MeshDNSName)
			meshRealIP(d, "+."+e.Zone)
		}
	}
	active, _ := tun.Bool("enable")
	for _, s := range et {
		rules = append(rules, "IP-CIDR,"+s+","+target+",no-resolve")
	}
	if active {
		for _, s := range exclusions {
			addUnique(tun, "route-exclude-address", s)
		}
		if stable && len(et) > 0 {
			if err := protectMeshRoutes(cfg, e.Routes, et); err != nil {
				return nil, err
			}
		}
	}
	ApplySeq(cfg, "rules", SeqPatch{Prepend: rules})
	return nil, nil
}

// mihomo checks consecutive domain policies as a longest-match trie,
// then tries rule-set/geosite matchers in order. Put mesh zones first and
// remove more specific overrides, including comma-separated aliases.
func meshDNSPolicy(d *yamlx.Map, zone, server string) {
	for _, field := range []string{"nameserver-policy", "proxy-server-nameserver-policy"} {
		if field == "proxy-server-nameserver-policy" && len(d.Slice("proxy-server-nameserver")) == 0 {
			continue
		}
		policy := yamlx.MapOf("+."+zone, server)
		d.Map(field).Range(func(k string, v any) bool {
			lower := strings.ToLower(k)
			if !strings.HasPrefix(lower, "geosite:") && !strings.HasPrefix(lower, "rule-set:") {
				var keep []string
				for part := range strings.SplitSeq(k, ",") {
					host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(part)), ".")
					if host != zone && !strings.HasSuffix(host, "."+zone) {
						keep = append(keep, part)
					}
				}
				if len(keep) == 0 {
					return true
				}
				k = strings.Join(keep, ",")
			}
			policy.Set(k, v)
			return true
		})
		d.Set(field, policy)
	}
	if len(d.Slice("direct-nameserver")) != 0 {
		d.Set("direct-nameserver-follow-policy", true)
	}
}
