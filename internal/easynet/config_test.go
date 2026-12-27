package easynet

import (
	"strings"
	"testing"
)

func TestEasyTierConfigPermissions(t *testing.T) {
	for raw, need := range map[string]bool{
		"hostname = 'forwarder'": false,
		"ipv4 = '10.4.1.3/24'":   true,
		"dhcp = false":           false,
		"dhcp = true":            true,
		"dhcp = '10.4.1.0/24'":   true,
		"dhcpv6 = true":          true,
		"ipv6 = 'fd00::3/64'":    true,
		"ipv4 = '10.4.1.3/24'\n[flags]\nno_tun = true # not a tun": false,
		"dhcp = true\n[network_identity]\nno_tun=true":             true,
	} {
		info, err := InspectConfig(raw)
		if err != nil || info.NeedsTUN() != need {
			t.Errorf("%s: %v, %v", raw, info.NeedsTUN(), err)
		}
	}
	if _, err := InspectConfig("network_secret='private-marker"); err == nil || strings.Contains(err.Error(), "private-marker") {
		t.Fatal("unredacted or absent parse error")
	}
}

func TestEasyTierNativePrefix(t *testing.T) {
	for ip, want := range map[string]string{"10.21.134.97/22": "10.21.132.0/22", "100.100.2.1/16": "100.100.0.0/16", "10.0.0.4/32": "", "10.0.0.4": "", "10.0.0.4/0": "", "127.0.0.1/8": "", "169.254.2.1/24": "", "224.1.2.3/24": ""} {
		st, err := parseCLIStatus([]byte(`{"ipv4_addr":"`+ip+`"}`), nil, nil)
		if err != nil || st.NativePrefix != want {
			t.Errorf("%s: %q %v", ip, st.NativePrefix, err)
		}
	}
}
