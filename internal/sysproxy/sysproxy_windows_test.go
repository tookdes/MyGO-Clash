package sysproxy

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestLANOptionsLayout(t *testing.T) {
	o := newLANOptions(perConnFlagsUI)
	if unsafe.Sizeof(uintptr(0)) == 8 && (unsafe.Sizeof(*o) != 64 || unsafe.Offsetof(o.text) != 16 || unsafe.Sizeof(perConnOptionList{}) != 32) {
		t.Fatal("unexpected WinINet ABI layout")
	}
}

func TestEncodeLAN(t *testing.T) {
	for _, fields := range [][3]string{{"localhost:7897", "<local>", ""}, {"", "", "http://localhost/pac"}, {}} {
		o, err := encodeLAN(proxyTypeDirect, fields[0], fields[1], fields[2])
		if err != nil {
			t.Fatal(err)
		}
		for i, field := range o.text {
			if field.value == nil || windows.UTF16PtrToString(field.value) != fields[i] {
				t.Fatalf("missing or incorrect field %d for %v", i, fields)
			}
		}
	}
	if _, err := encodeLAN(proxyTypeDirect, "", "bad\x00value", ""); err == nil {
		t.Fatal("accepted an embedded NUL")
	}
}

func TestLANProxyFlags(t *testing.T) {
	const pac = "http://127.0.0.1:33331/commands/pac"
	read := func(flags uint32) Proxy {
		return lanProxy(proxyTypeDirect|flags, "HTTPS=[::1]:7897;socks=old:1", "localhost;<local>", pac)
	}
	if p := read(0); p.Enabled || p.Host != "" || p.PAC != "" || len(p.Bypass) != 0 {
		t.Fatalf("disabled: %+v", p)
	}
	if p := read(proxyTypeProxy); !p.Enabled || p.Host != "::1" || p.Port != 7897 || p.PAC != "" || len(p.Bypass) != 2 {
		t.Fatalf("manual: %+v", p)
	}
	want := Proxy{Enabled: true, PAC: pac}
	if !want.Matches(read(proxyTypeAutoProxyURL)) || want.Matches(read(proxyTypeAutoProxyURL|proxyTypeProxy)) {
		t.Fatal("PAC and mixed modes not distinguished")
	}
}
