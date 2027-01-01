package profiles

import (
	"net/netip"
	"net/url"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// CheckRemote also enforces origin-specific restrictions before an incoming
// subscription can replace a valid local file or a same-URL sibling.
func CheckRemote(content []byte, subscription string) error {
	if len(content) > MaxSubscription {
		return errInvalidSubscription
	}
	cfg, err := parseProfile(content)
	if err != nil {
		return err
	}
	if err := validateSource(cfg); err != nil {
		return err
	}
	return checkFeedTargets(cfg, subscription)
}

// A remote feed is not permission to probe a second local service or read
// an arbitrary file. Inspect the source before local extensions are added.
// This is deliberately a static check: it does not resolve hostnames during
// import, nor claim to control redirects/DNS answers in the upstream core.
func checkFeedTargets(cfg *yamlx.Map, subscription string) error {
	origin, _ := url.Parse(strings.TrimSpace(subscription))
	checkURL := func(raw string) bool {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.User != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
			return false
		}
		// Keep explicitly selected local Sub-Store origins usable. Port
		// and scheme are part of the origin; a second port is not trusted.
		if origin != nil && origin.Scheme == u.Scheme && strings.EqualFold(origin.Host, u.Host) {
			return true
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if ip, err := netip.ParseAddr(host); err == nil {
			ip = ip.Unmap()
			return ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedAddressSpace.Contains(ip)
		}
		// Also exclude shortened/numeric IP spellings and local search names.
		if !strings.Contains(host, ".") || strings.Trim(host, ".0123456789") == "" {
			return false
		}
		for _, suffix := range []string{".localhost", ".local", ".home.arpa", ".internal"} {
			if strings.HasSuffix(host, suffix) {
				return false
			}
		}
		return true
	}
	check := func(m *yamlx.Map, provider bool) bool {
		for _, key := range m.Keys() {
			switch {
			case strings.EqualFold(key, "url"):
				if raw := m.String(key); raw != "" && !checkURL(raw) {
					return false
				}
			case provider && strings.EqualFold(key, "path"):
				p := strings.ReplaceAll(strings.TrimSpace(m.String(key)), `\`, "/")
				if strings.HasPrefix(p, "/") || strings.ContainsAny(p, ":\x00") || strings.Contains("/"+p+"/", "/../") {
					return false
				}
			}
		}
		return true
	}
	for _, section := range []string{"proxy-providers", "rule-providers"} {
		providers := cfg.Map(section)
		for _, name := range providers.Keys() {
			p := providers.Map(name)
			if !check(p, true) {
				return errInvalidSubscription
			}
			for _, key := range p.Keys() {
				if strings.EqualFold(key, "health-check") && !check(p.Map(key), false) {
					return errInvalidSubscription
				}
			}
		}
	}
	for _, raw := range cfg.Slice("proxy-groups") {
		group, _ := raw.(*yamlx.Map)
		if !check(group, false) {
			return errInvalidSubscription
		}
	}
	return nil
}
