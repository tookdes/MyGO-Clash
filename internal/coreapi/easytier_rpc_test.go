package coreapi

import "testing"

func TestEasyTierRPC(t *testing.T) {
	for raw, want := range map[string]string{
		"": "127.0.0.1:15888", " 18000 ": "127.0.0.1:18000", "localhost:80": "127.0.0.1:80",
		"127.0.0.1:65535": "127.0.0.1:65535", "[::1]:15888": "[::1]:15888",
	} {
		if got, err := EasyTierRPC(raw); err != nil || got != want {
			t.Errorf("EasyTierRPC(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"0", "-1", "65536", "127.0.0.1:0", "0.0.0.0:15888", "example.com:80", "[::1]:bad", "127.0.0.1"} {
		if _, err := EasyTierRPC(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}
