package enhance

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
	"go4.org/netipx"
)

// No credentials are ever included in the display/export tree. The core
// receives a reject placeholder and the node settings over its private API.
type EasyTier struct {
	Mode, ProxyName, Zone, Priority string
	NativePrefix                    string
	Routes                          []string
	JoinSelector, MagicDNS          bool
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

func ApplyMesh(cfg *yamlx.Map, t *Tailnet, e EasyTier) ([]LogEntry, error) {
	ts, et, err := MeshPrefixes(t, e)
	if err != nil {
		return nil, err
	}
	if e.Zone == "" {
		e.Zone = "et.net"
	}
	if t != nil {
		if e.MagicDNS {
			for _, s := range suffixes(*t) {
				if s == e.Zone || strings.HasSuffix(e.Zone, "."+s) || strings.HasSuffix(s, "."+e.Zone) {
					return nil, fmt.Errorf("%w: DNS %s / %s", ErrMeshConflict, s, e.Zone)
				}
			}
		}
		if t.Mode == "embedded" && e.Mode == "embedded" && t.ProxyName == e.ProxyName {
			return nil, errors.New("EasyTier and Tailscale must use distinct proxy names")
		}
		if notes := applyTailnet(cfg, *t, ts); len(notes) > 0 {
			return nil, errors.New(notes[0].Message)
		}
	}
	target := "DIRECT"
	if e.Mode == "embedded" {
		target = e.ProxyName
		proxies, groups := ProxyNames(cfg)
		if target == "" || slices.Contains(proxies, target) || slices.Contains(groups, target) {
			return nil, fmt.Errorf("EasyTier proxy name %q is unavailable", target)
		}
		cfg.Set("proxies", append(cfg.Slice("proxies"), yamlx.MapOf("name", target, "type", "reject")))
		if e.JoinSelector {
			joinFirstSelector(cfg, target)
		}
	}
	var rules []any
	if e.MagicDNS {
		rules = append(rules, "DOMAIN-SUFFIX,"+e.Zone+","+target)
		if d := cfg.Map("dns"); d != nil {
			key := "+." + e.Zone
			ns := "system"
			if e.Mode == "embedded" {
				ns = "easytier://" + e.ProxyName
			}
			pol := d.EnsureMap("nameserver-policy")
			if pol.Has(key) && pol.String(key) != ns {
				return nil, fmt.Errorf("%w: DNS policy %s", ErrMeshConflict, key)
			}
			pol.Set(key, ns)
			if d.String("fake-ip-filter-mode") != "whitelist" {
				addUnique(d, "fake-ip-filter", key)
			}
		}
	}
	tun := cfg.Map("tun")
	active, _ := tun.Bool("enable")
	if e.NativePrefix != "" && active {
		addUnique(tun, "route-exclude-address", e.NativePrefix)
	}
	for _, s := range et {
		rules = append(rules, "IP-CIDR,"+s+","+target+",no-resolve")
		if !active {
			continue
		}
		if e.Mode == "system" {
			addUnique(tun, "route-exclude-address", s)
			continue
		}
		addr, _ := netip.ParsePrefix(s)
		for _, raw := range tun.Slice("route-exclude-address") {
			if e.NativePrefix != "" && raw == e.NativePrefix {
				continue
			}
			if block, err := netip.ParsePrefix(fmt.Sprint(raw)); err == nil && block.Overlaps(addr) {
				return nil, fmt.Errorf("%w: EasyTier %s / TUN exclusion %s", ErrMeshConflict, s, block)
			}
		}
	}
	ApplySeq(cfg, "rules", SeqPatch{Prepend: rules})
	return nil, nil
}
