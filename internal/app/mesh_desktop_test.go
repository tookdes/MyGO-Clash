//go:build windows || darwin

package app

import (
	"context"
	"net/netip"
	"runtime"
	"slices"
	"testing"

	mihomo "github.com/metacubex/mihomo/config"
	tun "github.com/metacubex/sing-tun"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestMeshDesktopRoutePriority(t *testing.T) {
	e := config.EasyTier{Mode: "system"}
	st := coreapi.EasyTierStatus{Source: "system", BackendState: "Running", IPv4: "10.31.0.2", NativePrefix: "10.31.0.0/24", Routes: []string{"10.40.0.0/16"}}
	mesh := meshInput(e, st)
	for _, tc := range []struct {
		key, value string
		protect    bool
	}{
		{"route-exclude-address", "203.0.113.0/24", false},
		{"route-exclude-address", "10.40.1.0/24", true},
		{"inet4-route-exclude-address", "10.40.1.0/24", true},
		{"route-address", "10.40.0.0/16", true},
		{"inet4-route-address", "10.40.2.0/24", true},
		{"route-exclude-address", "10.0.0.0/8", false},
	} {
		t.Run(tc.key+"-"+tc.value, func(t *testing.T) {
			cfg := yamlx.MapOf("tun", yamlx.MapOf("enable", true, "auto-route", true, tc.key, []any{tc.value}))
			if _, err := enhance.ApplyMesh(cfg, nil, *mesh); err != nil {
				t.Fatal(err)
			}
			data, err := yamlx.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := mihomo.UnmarshalRawConfig(data)
			if err != nil {
				t.Fatal(err)
			}
			r := raw.Tun
			subnet := netip.MustParsePrefix("10.40.0.0/16")
			if slices.Contains(r.RouteExcludeAddress, subnet) != tc.protect || slices.Contains(r.RouteExcludeAddress, netip.MustParsePrefix(st.NativePrefix)) {
				t.Fatalf("unexpected adapter change: %v", r.RouteExcludeAddress)
			}
			opt := tun.Options{AutoRoute: r.AutoRoute, Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}, Inet4RouteAddress: append(r.RouteAddress, r.Inet4RouteAddress...), Inet4RouteExcludeAddress: append(r.RouteExcludeAddress, r.Inet4RouteExcludeAddress...)}
			ranges, err := opt.BuildAutoRouteRanges(false)
			if err != nil {
				t.Fatal(err)
			}
			for _, route := range ranges {
				if route.Overlaps(subnet) && route.Bits() >= subnet.Bits() {
					t.Fatalf("TUN %s could take traffic from %s", route, subnet)
				}
			}
		})
	}
}

func TestMeshSystemBypassConflictAndSplit(t *testing.T) {
	for _, priority := range []string{"ask", "easytier", "tailscale"} {
		t.Run(priority, func(t *testing.T) {
			var applied sysproxy.Proxy
			a := &App{setSysProxy: func(p sysproxy.Proxy) error { applied = p; return nil }}
			a.ts = &tailscaleManager{a: a, status: coreapi.TailscaleStatus{Source: "system", BackendState: "Running"}}
			a.et = &easyTierManager{a: a, snapshot: coreapi.EasyTierStatus{Source: "system", BackendState: "Running", IPv4: "10.21.1.2", NativePrefix: "10.21.1.0/24", Routes: []string{"100.90.1.0/24"}}}
			if priority == "ask" {
				a.et.snapshot.IPv4, a.et.snapshot.NativePrefix = "100.90.1.2", "100.90.1.0/24"
			}
			st := config.Defaults()
			st.SystemProxy.Enabled, st.SystemProxy.PAC, st.SystemProxy.UseDefaultBypass = true, false, false
			st.Tailscale.Mode, st.Tailscale.Coexist = "system", true
			st.EasyTier = config.EasyTier{Mode: "system", Coexist: true, Priority: priority}
			if err := a.applySystemProxy(st); err != nil {
				t.Fatal(err)
			}
			if !applied.Enabled || !slices.Contains(applied.Bypass, "*.ts.net") || len(a.lastSysSpec.omitted) != 0 {
				t.Fatal(applied.Bypass, a.lastSysSpec.omitted)
			}
			for _, entry := range sysproxy.NetworkBypass([]string{enhance.TailnetIPv4}) {
				if !slices.Contains(applied.Bypass, entry) {
					t.Fatalf("lost %s: %v", entry, applied.Bypass)
				}
			}
			if priority != "ask" && !slices.Contains(applied.Bypass, sysproxy.NetworkBypass([]string{"10.21.1.0/24"})[0]) {
				t.Fatalf("lost EasyTier: %v", applied.Bypass)
			}
		})
	}
}

func TestMeshSystemBypassReadsOnlyCachedDNS(t *testing.T) {
	calls := 0
	a := &App{ctx: t.Context(), setSysProxy: func(p sysproxy.Proxy) error { calls++; return nil }}
	a.et = &easyTierManager{a: a, profile: "a", snapshot: coreapi.EasyTierStatus{Source: "external", BackendState: "Running"}}
	a.et.dns.lookup = func(context.Context, string) []netip.Addr {
		t.Error("system proxy tried to resolve a peer")
		return nil
	}
	st := config.Defaults()
	st.EasyTier = dnsProfile("[[peer]]\nuri='tcp://peer.test.invalid:1'")
	st.EasyTier.Coexist = true
	st.Tailscale.Mode, st.Tailscale.Coexist = "system", true
	// Use a learned private /25 not already covered by the default bypass.
	st.SystemProxy.Enabled, st.SystemProxy.UseDefaultBypass, st.SystemProxy.PAC = true, false, false
	for i := range 3 {
		if i == 1 {
			a.et.snapshot.Routes = []string{"192.168.100.0/25"}
		}
		if err := a.applySystemProxy(st); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" && i > 0 {
			if calls != 1 || !slices.Equal(a.lastSysSpec.omitted, []string{"192.168.100.0/25"}) || !a.snapshot().SystemProxy || a.snapshot().SystemProxyError != "" {
				t.Fatalf("must warn without reapplying or marking the proxy off: writes=%d, omitted=%v", calls, a.lastSysSpec.omitted)
			}
		}
	}
}
