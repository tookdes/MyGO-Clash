package profiles

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// A local template or rules-only import is fine, but a refresh must supply
// actual exits. Check structure without loading providers or opening sockets.
func validateRefresh(cfg *yamlx.Map) error {
	bad := errors.New("invalid subscription configuration")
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
	names := make(map[string]bool)
	for _, key := range []string{"proxies", "proxy-groups"} {
		for _, v := range cfg.Slice(key) {
			p, _ := v.(*yamlx.Map)
			if p == nil {
				return bad
			}
			name := field(p, "name")
			if key == "proxies" {
				name = nodeName(p.Value("name"))
			}
			if name == "" || names[name] || field(p, "type") == "" {
				return bad
			}
			names[name] = true
			if key == "proxy-groups" {
				switch field(p, "type") {
				case "select", "url-test", "fallback", "load-balance", "relay":
				default:
					return bad
				}
				for _, list := range []string{"proxies", "use"} {
					if p.Value(list) == nil {
						continue
					}
					members, ok := p.Value(list).([]any)
					if !ok {
						return bad
					}
					for _, member := range members {
						s, _ := member.(string)
						if list == "proxies" {
							s = nodeName(member)
						}
						if strings.TrimSpace(s) == "" {
							return bad
						}
					}
				}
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
	for _, key := range providers.Keys() {
		p := providers.Map(key)
		if p == nil || strings.TrimSpace(key) == "" {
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
		return strings.TrimSpace(n)
	case int, int64, uint64:
		return fmt.Sprint(n)
	case float64:
		return strconv.FormatFloat(n, 'E', -1, 64)
	}
	return ""
}

func subscriptionNodes(nodes []any) (hasExit, valid bool) {
	for _, v := range nodes {
		p, _ := v.(*yamlx.Map)
		if p == nil || nodeName(p.Value("name")) == "" {
			return false, false
		}
		// Mirror mihomo's adapter types without constructing live adapters.
		switch field(p, "type") {
		case "direct", "reject", "rematch", "dns":
			continue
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
	if field(p, "type") == "hysteria2" && p.Has("ports") {
		ports := p.Value("ports")
		switch ports.(type) {
		case string, int, int64, uint64:
		default:
			return false
		}
		ranges, err := utils.NewUnsignedRanges[uint16](fmt.Sprint(ports))
		if err != nil || len(ranges) == 0 {
			return err == nil && port > 0
		}
		return !ranges.Check(0)
	}
	if !p.Has("port") {
		switch field(p, "type") {
		case "hysteria":
			return field(p, "ports") != ""
		case "mieru":
			return field(p, "port-range") != ""
		}
	}
	return port > 0
}
