package sysproxy

import (
	"slices"
	"testing"
)

func TestWindowsMeshBypass(t *testing.T) {
	got := windowsNetworks([]string{"192.168.5.6/23", "10.1.0.0/16", "10.16.3.0/24", "100.64.1.16/31", "198.51.100.42/32", "0.0.0.0/0", "invalid"})
	want := []string{"192.168.4.*", "192.168.5.*", "10.1.*", "10.16.3.*", "100.64.1.16", "100.64.1.17", "198.51.100.42"}
	if !slices.Equal(got, want) {
		t.Fatalf("bypass = %v, want %v", got, want)
	}
}
