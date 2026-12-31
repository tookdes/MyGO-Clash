package sysproxy

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DefaultBypass is what skips the proxy on Windows.
var DefaultBypass = []string{
	"localhost", "127.*", "192.168.*", "10.*",
	"172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.20.*", "172.21.*", "172.22.*", "172.23.*",
	"172.24.*", "172.25.*", "172.26.*", "172.27.*", "172.28.*", "172.29.*", "172.30.*", "172.31.*",
	"<local>",
}

var (
	wininet              = windows.NewLazySystemDLL("wininet.dll")
	internetSetOptionW   = wininet.NewProc("InternetSetOptionW")
	internetQueryOptionW = wininet.NewProc("InternetQueryOptionW")
	globalFree           = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

const (
	optionRefresh         = 37
	optionSettingsChanged = 39
	optionPerConnection   = 75
	perConnFlags          = 1
	perConnProxyServer    = 2
	perConnProxyBypass    = 3
	perConnAutoconfigURL  = 4
	perConnFlagsUI        = 10
	proxyTypeDirect       = 0x1
	proxyTypeProxy        = 0x2
	proxyTypeAutoProxyURL = 0x4
	proxyTypeAutoDetect   = 0x8
)

// The four INTERNET_PER_CONN_OPTIONW records are contiguous. Give the
// union its actual type so the GC sees strings, never the flags as a pointer.
type lanOptions struct {
	option uint32
	_      uint32
	flags  uint64
	text   [3]struct {
		option uint32
		_      uint32
		value  *uint16
	}
}

func newLANOptions(flagOption uint32) *lanOptions {
	o := &lanOptions{option: flagOption}
	o.text[0].option = perConnProxyServer
	o.text[1].option = perConnProxyBypass
	o.text[2].option = perConnAutoconfigURL
	return o
}

// perConnOptionList is INTERNET_PER_CONN_OPTION_LISTW.
type perConnOptionList struct {
	size        uint32
	connection  *uint16
	optionCount uint32
	optionError uint32
	options     *lanOptions
}

func encodeLAN(flags uint32, server, bypass, pac string) (*lanOptions, error) {
	opts := newLANOptions(perConnFlags)
	opts.flags = uint64(flags)
	for i, s := range []string{server, bypass, pac} {
		p, err := windows.UTF16PtrFromString(s)
		if err != nil {
			return nil, fmt.Errorf("proxy option %d: %w", opts.text[i].option, err)
		}
		opts.text[i].value = p // explicitly clear inactive fields, too
	}
	return opts, nil
}

// Once end-session is committed there are no remaining consumers to
// notify. Finish the durable LAN write and lease verification first; a
// synchronous broadcast to other exiting processes can stall shutdown.
var endingSession atomic.Bool

func SessionEnding() { endingSession.Store(true) }

// apply sets the options of the LAN connection and tells applications.
func apply(flags uint32, server, bypass, pac string) error {
	opts, err := encodeLAN(flags, server, bypass, pac)
	if err != nil {
		return err
	}
	list := perConnOptionList{optionCount: 4, options: opts}
	list.size = uint32(unsafe.Sizeof(list))
	r, _, err := internetSetOptionW.Call(0, optionPerConnection, uintptr(unsafe.Pointer(&list)), uintptr(list.size))
	runtime.KeepAlive(opts)
	if r == 0 {
		return fmt.Errorf("setting LAN proxy option %d: %w", list.optionError, err)
	}
	if !endingSession.Load() {
		internetSetOptionW.Call(0, optionSettingsChanged, 0, 0)
		internetSetOptionW.Call(0, optionRefresh, 0, 0)
	}
	return nil
}

func setManual(p Proxy) error {
	return apply(proxyTypeDirect|proxyTypeProxy, p.Server(), strings.Join(p.Bypass, ";"), "")
}

func setPAC(url string) error { return apply(proxyTypeDirect|proxyTypeAutoProxyURL, "", "", url) }

func setDirect() error { return apply(proxyTypeDirect, "", "", "") }

func get() (Proxy, error) {
	v, err := (lanBackend{}).read(target{})
	if err != nil {
		return Proxy{}, err
	}
	return lanProxy(v.Flags, v.Server, v.Bypass, v.PAC), nil
}

type lanBackend struct{}

func nativeBackend() backend                       { return lanBackend{} }
func (lanBackend) targets(Proxy) ([]target, error) { return []target{{Field: "LAN"}}, nil }
func (lanBackend) read(target) (value, error) {
	return readLAN(queryLAN)
}

// WinINet specifies FLAGS_UI for reading the user's configured WPAD bit
// and FLAGS for writing. FLAGS can report effective detection instead. Do
// not switch views mid-lease on an unrelated query failure.
func readLAN(query func(uint32) (value, error)) (value, error) {
	v, err := query(perConnFlagsUI)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
		return query(perConnFlags)
	}
	return v, err
}

// WPAD can select a different PAC ahead of the explicit proxy. Suspend it
// while we own the route; Lease restores the original UI bit on release.
func (lanBackend) plan(_ target, _ value, p Proxy) (value, error) {
	if p.PAC != "" {
		return value{Flags: proxyTypeDirect | proxyTypeAutoProxyURL, PAC: p.PAC}, nil
	}
	return value{Flags: proxyTypeDirect | proxyTypeProxy, Server: p.Server(), Bypass: strings.Join(p.Bypass, ";")}, nil
}
func (lanBackend) write(_ target, v value) error { return apply(v.Flags, v.Server, v.Bypass, v.PAC) }

func queryLAN(flagOption uint32) (value, error) {
	opts := newLANOptions(flagOption)
	list := perConnOptionList{optionCount: 4, options: opts}
	list.size = uint32(unsafe.Sizeof(list))
	size := list.size
	r, _, err := internetQueryOptionW.Call(0, optionPerConnection, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	for _, field := range opts.text {
		if field.value != nil {
			defer globalFree.Call(uintptr(unsafe.Pointer(field.value)))
		}
	}
	if r == 0 {
		return value{}, fmt.Errorf("querying LAN proxy option %d: %w", list.optionError, err)
	}
	return value{Flags: uint32(opts.flags), Server: windows.UTF16PtrToString(opts.text[0].value),
		Bypass: windows.UTF16PtrToString(opts.text[1].value), PAC: windows.UTF16PtrToString(opts.text[2].value)}, nil
}

func lanProxy(flags uint32, server, bypass, pac string) Proxy {
	// Keep the first web endpoint for display, but never let one matching
	// protocol hide a changed HTTPS route, WPAD or another active mode.
	var p Proxy
	p.competing = flags&proxyTypeAutoDetect != 0 || flags&(proxyTypeProxy|proxyTypeAutoProxyURL) == proxyTypeProxy|proxyTypeAutoProxyURL
	if flags&proxyTypeAutoProxyURL != 0 && pac != "" {
		p.Enabled, p.PAC = true, pac
	}
	if flags&proxyTypeProxy == 0 {
		return p
	}
	p.Enabled = true
	// "host:port", or "http=host:port;https=...;socks=..."
	if strings.Contains(server, "=") || strings.Contains(server, ";") {
		p.competing = true
		parts := strings.Split(server, ";")
		server = ""
		for _, part := range parts {
			if k, v, ok := strings.Cut(strings.ToLower(strings.TrimSpace(part)), "="); ok && (k == "http" || k == "https") {
				server = strings.TrimSpace(v)
				break
			}
		}
	}
	if host, port, err := net.SplitHostPort(server); err == nil {
		p.Host = host
		p.Port, _ = strconv.Atoi(port)
	}
	p.Bypass = ParseBypass(bypass)
	return p
}
