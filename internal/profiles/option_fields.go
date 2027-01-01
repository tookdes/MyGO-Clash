package profiles

import (
	"reflect"
	"strings"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// Only descend through typed options. Provider names, headers, hosts and
// other user-keyed maps are not option names. Keep the original spelling
// for the core (notably group name and proxy type require exact keys).
type optionFields map[string]optionFields

func fieldsOf(keys string) optionFields {
	fields := optionFields{}
	for _, key := range strings.Fields(keys) {
		fields[key] = nil
	}
	return fields
}

func (fields optionFields) add(t reflect.Type, tag string) {
	for i := range t.NumField() {
		f := t.Field(i)
		key, _, _ := strings.Cut(f.Tag.Get(tag), ",")
		typ := f.Type
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
			typ = typ.Elem()
		}
		if f.Anonymous && typ.Kind() == reflect.Struct {
			fields.add(typ, tag)
		} else if key != "" && key != "-" {
			var nested optionFields
			if typ.Kind() == reflect.Struct {
				nested = optionFields{}
				nested.add(typ, tag)
			}
			fields[strings.ToLower(key)] = nested
		}
	}
}

func (fields optionFields) unique(m *yamlx.Map, proxy bool) bool {
	seen := map[string]bool{}
	for _, key := range m.Keys() {
		// EqualFold also equates long s with ASCII s.
		k := strings.ReplaceAll(strings.ToLower(key), "\u017f", "s")
		if proxy {
			k = structure.DefaultKeyReplacer.Replace(k)
		}
		nested, known := fields[k]
		if !known {
			continue
		}
		if seen[k] {
			return false
		}
		seen[k] = true
		if nested != nil {
			if !nested.unique(m.Map(key), proxy) {
				return false
			}
			for _, item := range m.Slice(key) {
				child, _ := item.(*yamlx.Map)
				if !nested.unique(child, proxy) {
					return false
				}
			}
		}
	}
	return true
}

var groupFields = func() optionFields {
	fields := optionFields{}
	for _, opt := range []any{outboundgroup.GroupCommonOption{}, outboundgroup.SelectorOption{}, outboundgroup.URLTestOption{}, outboundgroup.LoadBalanceOption{}} {
		fields.add(reflect.TypeOf(opt), "group")
	}
	return fields
}()

// The provider schemas are private in mihomo.
var ruleProviderFields = fieldsOf("type behavior path url proxy format interval size-limit payload header path-in-bundle")
var proxyProviderFields = func() optionFields {
	fields := fieldsOf("type path url proxy interval filter exclude-filter exclude-type dialer-proxy size-limit payload age-secret-key header")
	fields["health-check"] = fieldsOf("enable url interval timeout lazy expected-status")
	fields["override"] = fieldsOf("tfo mptcp udp udp-over-tcp up down dialer-proxy skip-cert-verify name-cert-verify interface-name routing-mark ip-version additional-prefix additional-suffix override-expr")
	fields["override"]["proxy-name"] = fieldsOf("pattern target")
	return fields
}()

var proxyFields = func() map[string]optionFields {
	options := map[string]any{
		"ss": outbound.ShadowSocksOption{}, "ssr": outbound.ShadowSocksROption{},
		"socks5": outbound.Socks5Option{}, "http": outbound.HttpOption{},
		"vmess": outbound.VmessOption{}, "vless": outbound.VlessOption{},
		"snell": outbound.SnellOption{}, "trojan": outbound.TrojanOption{},
		"hysteria": outbound.HysteriaOption{}, "hysteria2": outbound.Hysteria2Option{},
		"wireguard": outbound.WireGuardOption{}, "tuic": outbound.TuicOption{},
		"shadowquic": outbound.ShadowQuicOption{}, "gost-relay": outbound.GostRelayOption{},
		"direct": outbound.DirectOption{}, "dns": outbound.DnsOption{},
		"reject": outbound.RejectOption{}, "rematch": outbound.RematchOption{},
		"ssh": outbound.SshOption{}, "mieru": outbound.MieruOption{},
		"anytls": outbound.AnyTLSOption{}, "sudoku": outbound.SudokuOption{},
		"masque": outbound.MasqueOption{}, "trusttunnel": outbound.TrustTunnelOption{},
		"naive": outbound.NaiveOption{}, "openvpn": outbound.OpenVPNOption{},
		"tailscale": outbound.TailscaleOption{}, "zerotier": outbound.ZeroTierOption{}, "easytier": outbound.EasyTierOption{},
	}
	mux := optionFields{}
	mux.add(reflect.TypeOf(outbound.SingMuxOption{}), "proxy")
	result := map[string]optionFields{}
	for kind, opt := range options {
		fields := fieldsOf("type")
		fields.add(reflect.TypeOf(opt), "proxy")
		fields["smux"] = mux
		result[kind] = fields
	}
	return result
}()
