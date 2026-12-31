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

func TestLANAutoDetectLease(t *testing.T) {
	const autoDetect = 8
	original := value{Flags: proxyTypeDirect | autoDetect}
	for _, p := range []Proxy{{Host: "127.0.0.1", Port: 7897}, {PAC: "http://localhost/pac"}} {
		written, err := (lanBackend{}).plan(target{}, original, p)
		if err != nil || written.Flags&autoDetect != 0 {
			t.Fatalf("competing WPAD route: %+v %v", written, err)
		}
		c := change{Target: target{Field: "LAN"}, Original: original, Written: written}
		if restored, owned := c.restoreValue(written); !owned || restored != original {
			t.Fatalf("lost original detection: %+v", restored)
		}
	}
	for _, queryErr := range []error{nil, windows.ERROR_INVALID_PARAMETER, windows.ERROR_ACCESS_DENIED} {
		v, err := readLAN(func(option uint32) (value, error) {
			if option == perConnFlagsUI {
				return original, queryErr
			}
			if queryErr != windows.ERROR_INVALID_PARAMETER {
				t.Fatal("unexpected switch to effective flags")
			}
			return value{Flags: proxyTypeDirect}, nil
		})
		if queryErr == windows.ERROR_ACCESS_DENIED {
			if err != queryErr {
				t.Fatal(err)
			}
		} else if err != nil || (v == original) != (queryErr == nil) {
			t.Fatalf("read=%+v err=%v", v, err)
		}
	}
}

func TestLANGuardDetectsCompetingRoutes(t *testing.T) {
	want := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}
	for _, p := range []Proxy{
		lanProxy(1, want.Server(), "", ""),
		lanProxy(3, "127.0.0.1:8888", "", ""),
		lanProxy(3, "http="+want.Server()+";https=other:8080", "", ""),
		lanProxy(3, "https="+want.Server(), "", ""),
		lanProxy(11, want.Server(), "", ""),
		lanProxy(7, want.Server(), "", "http://localhost/pac"),
	} {
		if want.Matches(p) {
			t.Fatal("missed a disabled, split or competing route", p)
		}
	}
	if !want.Matches(lanProxy(3, want.Server(), "changed", "inactive")) {
		t.Fatal("bypass or inactive data caused a repair")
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
