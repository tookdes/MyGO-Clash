package sysproxy

import (
	"slices"
	"strings"
	"testing"
)

func TestWindowsMeshBypass(t *testing.T) {
	got := windowsNetworks([]string{"192.168.5.6/23", "10.1.0.0/16", "10.16.3.0/24", "100.64.1.16/31", "198.51.100.42/32", "0.0.0.0/0", "invalid"})
	want := []string{"192.168.4.*", "192.168.5.*", "10.1.*", "10.16.3.*", "100.64.1.16", "100.64.1.17", "198.51.100.42"}
	if !slices.Equal(got, want) {
		t.Fatalf("bypass = %v, want %v", got, want)
	}
}

func TestWindowsMeshBypassBudgetIsExplicit(t *testing.T) {
	got, omitted := appendNetworkBypassForOS("windows", []string{"localhost", "*.ts.net"}, []string{"100.64.0.0/10", "198.51.100.0/25"}, true)
	if !slices.Equal(omitted, []string{"198.51.100.0/25"}) || !slices.Contains(got, "100.90.*") || slices.Contains(got, "198.51.100.*") {
		t.Fatalf("skipped %v, applied %v", omitted, got)
	}
	for _, entry := range got {
		if strings.HasPrefix(entry, "198.51.100.") {
			t.Fatalf("partial bypass: %v", got)
		}
	}
}

func TestWindowsMeshUnionBeforeBudget(t *testing.T) {
	got, omitted := appendNetworkBypassForOS("windows", nil, []string{"100.64.0.0/11", "100.96.0.0/11", "100.90.1.0/24", "198.51.100.0/25", "198.51.100.128/25"}, false)
	if len(omitted) != 0 || len(got) != 65 || !slices.Contains(got, "100.90.*") || !slices.Contains(got, "198.51.100.*") {
		t.Fatalf("fragmented union: omitted %v, applied %v", omitted, got)
	}
}

func TestWindowsBypassDedupAndBudget(t *testing.T) {
	base := []string{"localhost", "10.*", "192.168.*"}
	got, omitted := appendNetworkBypassForOS("windows", slices.Clone(base), []string{
		"10.144.144.0/24", "192.168.50.0/24", "172.16.5.0/24", // covered by DefaultBypass
		"100.64.0.0/10",   // Tailscale CGNAT: 64 entries (~604 bytes)
		"198.51.100.1/32", // public endpoint
		"45.0.0.0/9",      // 128 entries: must not push ProxyOverride past budget
		"46.0.0.0/9",
	}, true)
	if slices.Contains(got, "10.144.144.*") || slices.Contains(got, "192.168.50.*") || slices.Contains(got, "172.16.5.*") {
		t.Fatalf("duplicated default bypass entries: %v", got)
	}
	if !slices.Contains(got, "100.64.*") || !slices.Contains(got, "100.127.*") || !slices.Contains(got, "198.51.100.1") {
		t.Fatalf("missing expected Windows bypass entries: %v", got)
	}
	if len(omitted) == 0 {
		t.Fatal("missing budget warning")
	}
	if joined := strings.Join(got, ";"); len(joined) > maxWindowsBypassBytes {
		t.Fatalf("bypass string exceeded WinINet budget: %d > %d", len(joined), maxWindowsBypassBytes)
	}
}
