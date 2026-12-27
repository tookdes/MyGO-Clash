package config

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
)

// EasyTierImport is a profile and its credential read from an EasyTier
// TOML configuration file, ready to add to the embedded-node profiles.
// The credential (the network secret, or the web config-server endpoint)
// lives in the sealed store, never in the profile, so it travels separately.
type EasyTierImport struct {
	Profile EasyTierProfile
	Secret  string
}

// ParseEasyTierTOML reads the subset of an EasyTier configuration that the
// embedded node uses: [network_identity], [[peer]], [[proxy_network]],
// [[exit_node]], [flags] and [config_server], and the top-level hostname,
// ipv4, dhcp, instance_name and exit_nodes. Everything else is ignored, so
// a full config.toml from the EasyTier CLI or GUI imports without trimming.
func ParseEasyTierTOML(data []byte) (EasyTierImport, error) {
	var out EasyTierImport
	p := &out.Profile
	var (
		section  string
		webURL   string
		webToken string
	)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for lineNo := 1; sc.Scan(); lineNo++ {
		raw := strings.TrimSpace(sc.Text())
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		if name, ok := sectionName(raw); ok {
			section = name
			continue
		}
		key, value, ok := splitKV(raw)
		if !ok {
			return out, fmt.Errorf("EasyTier TOML line %d: expected key = value", lineNo)
		}
		switch section {
		case "network_identity":
			switch key {
			case "network_name":
				p.NetworkName = unquote(value)
			case "network_secret":
				out.Secret = unquote(value)
			}
		case "peer":
			if key == "uri" {
				p.Peers = append(p.Peers, unquote(value))
			}
		case "proxy_network":
			if key == "cidr" {
				p.ProxyNetworks = append(p.ProxyNetworks, unquote(value))
			}
		case "exit_node":
			if key == "cidr" {
				p.ExitNodes = append(p.ExitNodes, unquote(value))
			}
		case "flags":
			switch key {
			case "latency_first":
				p.LatencyFirst, _ = strconv.ParseBool(strings.TrimSpace(value))
			case "enable_kcp_proxy":
				p.EnableKCP, _ = strconv.ParseBool(strings.TrimSpace(value))
			case "enable_quic_proxy":
				p.EnableQUIC, _ = strconv.ParseBool(strings.TrimSpace(value))
			case "enable_encryption":
				p.Encryption = parseBoolPtr(value)
			case "private_mode":
				p.PrivateMode = parseBoolPtr(value)
			case "mtu":
				p.MTU, _ = strconv.Atoi(strings.TrimSpace(value))
			case "tld_dns_zone":
				p.TLDDNSZone = strings.Trim(unquote(value), ".")
			}
		case "config_server":
			switch key {
			case "url":
				webURL = unquote(value)
			case "auth_token":
				webToken = unquote(value)
			}
		default:
			switch key {
			case "hostname":
				p.Hostname = unquote(value)
			case "ipv4":
				p.IPv4 = unquote(value)
			case "dhcp":
				p.DHCP, _ = strconv.ParseBool(strings.TrimSpace(value))
			case "instance_name":
				if p.Name == "" {
					p.Name = unquote(value)
				}
			case "exit_nodes":
				p.ExitNodes = append(p.ExitNodes, splitArray(value)...)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return out, err
	}
	// A config server chooses the Web mode; its endpoint goes in the secret.
	if webURL != "" || webToken != "" {
		p.Web = true
		p.NetworkName = ""
		out.Secret = webEndpoint(webURL, webToken)
		return out, nil
	}
	// EasyTier's dhcp and ipv4 mirror each other: an explicit static address
	// means no DHCP, and DHCP asks the network for the address.
	if p.DHCP {
		p.IPv4 = ""
	} else if p.IPv4 == "" {
		p.DHCP = true
	}
	if p.NetworkName == "" {
		return out, fmt.Errorf("EasyTier TOML has no [network_identity] network_name and no [config_server]")
	}
	return out, nil
}

// sectionName returns the name of a TOML table line such as
// "[network_identity]" or "[[peer]]", or false for other lines.
func sectionName(raw string) (string, bool) {	if !strings.HasPrefix(raw, "[") {
		return "", false
	}
	if strings.HasPrefix(raw, "[[") {
		end := strings.LastIndex(raw, "]]")
		if end < 0 {
			return "", false
		}
		return strings.Trim(strings.TrimSpace(raw[2:end]), `"'`), true
	}
	end := strings.IndexByte(raw, ']')
	if end < 0 {
		return "", false
	}
	return strings.Trim(strings.TrimSpace(raw[1:end]), `"'`), true
}

// splitKV splits "key = value", trimming quotes from the key and a
// trailing comment from the value.
func splitKV(raw string) (key, value string, ok bool) {
	raw = strings.TrimSpace(raw)
	eq := strings.IndexByte(raw, '=')
	if eq < 0 {
		return "", "", false
	}
	key = strings.Trim(strings.TrimSpace(raw[:eq]), `"'`)
	value = stripComment(strings.TrimSpace(raw[eq+1:]))
	return key, value, key != ""
}

// stripComment drops a # comment outside a quoted string.
func stripComment(s string) string {
	inStr := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inStr = !inStr
		case '#':
			if !inStr {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return strings.TrimSpace(s)
}

// unquote returns the value of a basic or literal TOML string.
func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if v, err := strconv.Unquote(s); err == nil {
			return v
		}
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	return s
}

// splitArray splits a TOML array of strings such as `["a", "b"]`.
func splitArray(s string) []string {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil
	}
	inner := s[1 : len(s)-1]
	var out []string
	inStr := false
	start := 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '"':
			inStr = !inStr
		case ',':
			if !inStr {
				if v := unquote(inner[start:i]); v != "" {
					out = append(out, v)
				}
				start = i + 1
			}
		}
	}
	if v := unquote(inner[start:]); v != "" {
		out = append(out, v)
	}
	return out
}

// webEndpoint combines a config-server URL and its auth token into the
// endpoint the Web client takes: "tcp://host:port" plus the token in the
// path, or the shorthand token alone.
func webEndpoint(url, token string) string {
	url, token = strings.TrimSpace(url), strings.TrimSpace(token)
	switch {
	case url == "":
		return token
	case token == "":
		return url
	default:
		return strings.TrimRight(url, "/") + "/" + token
	}
}

// parseBoolPtr parses a TOML boolean into a pointer, so an absent flag
// stays distinguishable from an explicit false.
func parseBoolPtr(s string) *bool {
	v, _ := strconv.ParseBool(strings.TrimSpace(s))
	return &v
}
