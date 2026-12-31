package enhance

import (
	"slices"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

var blockedRuntimeKeys = []string{
	// Top-level TLS controls process-wide trust (including mihomo's
	// custom-certifactes); outbound TLS settings are independent.
	"tls", "listeners", "tunnels", "ss-config", "vmess-config", "tuic-server",
	"external-controller-unix", "external-controller-pipe", "external-controller-tls",
	"external-controller-routing-mark", "external-doh-server", "external-ui", "external-ui-url", "external-ui-name",
}

// GuardRuntime runs after extensions, before splitting display and core YAML.
func GuardRuntime(cfg *yamlx.Map) []LogEntry {
	return GuardRuntimeWithDNS(cfg, nil)
}

// Only the app's DNS override can authorize a DNS listener.
func GuardRuntimeWithDNS(cfg, applied *yamlx.Map) []LogEntry {
	var logs []LogEntry
	// Extensions run after top-level key normalization. Only the canonical
	// geox-url restored from the app-owned snapshot may survive.
	for _, key := range slices.Clone(cfg.Keys()) {
		if key != "tls" && strings.EqualFold(key, "tls") || key != "geox-url" && strings.EqualFold(key, "geox-url") {
			cfg.Delete(key)
			logs = append(logs, LogEntry{"warn", key + " is disabled for the embedded core"})
		}
	}
	for _, key := range blockedRuntimeKeys {
		if cfg.Has(key) {
			cfg.Delete(key)
			logs = append(logs, LogEntry{"warn", key + " is disabled for the embedded core"})
		}
	}
	dns := cfg.Map("dns")
	for _, key := range slices.Clone(dns.Keys()) {
		if strings.EqualFold(key, "listen") && key != "listen" {
			dns.Delete(key)
		}
	}
	if listen, ok := applied.Map("dns").Get("listen"); ok {
		cfg.EnsureMap("dns").Set("listen", yamlx.CloneValue(listen))
	} else if dns.Has("listen") {
		dns.Delete("listen")
		logs = append(logs, LogEntry{"warn", "dns.listen requires a DNS override"})
	}
	// Do not let profiles manage the host firewall or system clock.
	ipt := cfg.Map("iptables")
	if ipt.Has("enable") && ipt.Value("enable") != false {
		ipt.Set("enable", false)
		logs = append(logs, LogEntry{"warn", "automatic iptables management disabled for the embedded core"})
	}
	if ntp := cfg.Map("ntp"); ntp.Has("write-to-system") {
		ntp.Set("write-to-system", false)
	}
	for _, item := range cfg.Slice("proxy-groups") {
		if g, ok := item.(*yamlx.Map); ok {
			guardEmptyGroup(g)
		}
	}
	return logs
}

// mihomo defaults empty groups to COMPATIBLE (a direct outbound). Providers
// can be unavailable, and exclusions can remove even static members. Set the
// fallback, not a member: a populated selector must keep its original order.
func guardEmptyGroup(g *yamlx.Map) {
	// The group decoder prefers exact keys, then matches case-insensitively.
	fallback := "empty-fallback"
	dynamic := false
	for _, key := range g.Keys() {
		switch strings.ToLower(key) {
		case "empty-fallback":
			if !g.Has("empty-fallback") {
				fallback = key
			}
		case "use":
			dynamic = dynamic || len(g.Slice(key)) > 0
		case "include-all", "include-all-providers", "include-all-proxies":
			on, _ := g.Bool(key)
			n, _ := g.Int(key)
			dynamic = dynamic || on || n != 0
		case "exclude-filter", "exclude-type":
			dynamic = dynamic || g.String(key) != ""
		}
	}
	if dynamic && g.String(fallback) == "" {
		g.Set(fallback, "REJECT")
	}
}
