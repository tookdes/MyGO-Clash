package app

import (
	"context"
	"sync"
	"sync/atomic"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wlan         = windows.NewLazySystemDLL("wlanapi.dll")
	wlanOpen     = wlan.NewProc("WlanOpenHandle")
	wlanClose    = wlan.NewProc("WlanCloseHandle")
	wlanRegister = wlan.NewProc("WlanRegisterNotification")
	wlanEnum     = wlan.NewProc("WlanEnumInterfaces")
	wlanQuery    = wlan.NewProc("WlanQueryInterface")
	wlanFree     = wlan.NewProc("WlanFreeMemory")
	// A Windows callback thunk cannot be freed. Allocate just one, on demand,
	// and pass the native handle instead of retaining a Go pointer in Windows.
	wlanCallback = sync.OnceValue(func() uintptr { return windows.NewCallback(wlanNotify) })
	wlanFeeds    sync.Map // handle -> *wlanSession
)

const (
	wlanACM               = 8
	wlanConnected         = 1
	wlanCurrentConnection = 7
)

type wlanSession struct {
	wifiFeed
	handle uintptr
	active atomic.Pointer[windows.GUID]
}

// Prefixes of WLAN_NOTIFICATION_DATA and WLAN_CONNECTION_ATTRIBUTES.
type wlanEvent struct {
	source, code uint32
	id           windows.GUID
}

type wlanConnection struct {
	state, mode uint32
	profile     [256]uint16
	length      uint32
	ssid        [32]byte
}

type wlanInterface struct {
	id          windows.GUID
	description [256]uint16
	state       uint32
}

func wlanNotify(e *wlanEvent, handle uintptr) uintptr {
	if e == nil || e.source != wlanACM {
		return 0
	}
	v, ok := wlanFeeds.Load(handle)
	if !ok {
		return 0
	}
	s := v.(*wlanSession)
	switch e.code {
	case 14, 21: // interface removal, disconnected
		if id := s.active.Load(); id != nil && *id == e.id {
			s.left.Store(true)
		}
	case 10, 13: // connection complete, interface arrival
	default:
		return 0 // in particular, ignore background scans
	}
	select {
	case s.changed <- struct{}{}:
	default:
	}
	return 0
}

func openWiFi() (*wifiFeed, error) {
	for _, p := range []*windows.LazyProc{wlanOpen, wlanClose, wlanRegister, wlanEnum, wlanQuery, wlanFree} {
		if err := p.Find(); err != nil {
			return nil, err
		}
	}
	var version uint32
	var h uintptr
	if rc, _, _ := wlanOpen.Call(2, 0, uintptr(unsafe.Pointer(&version)), uintptr(unsafe.Pointer(&h))); rc != 0 {
		return nil, windows.Errno(rc)
	}
	s := &wlanSession{handle: h}
	s.changed = make(chan struct{}, 1)
	s.read = s.current
	s.close = func() {
		wlanFeeds.Delete(h)
		wlanClose.Call(h, 0) // deregisters notifications and waits for callbacks
	}
	wlanFeeds.Store(h, s)
	if rc, _, _ := wlanRegister.Call(h, wlanACM, 0, wlanCallback(), h, 0, 0); rc != 0 {
		s.close()
		return nil, windows.Errno(rc)
	}
	return &s.wifiFeed, nil
}

func (s *wlanSession) current(ctx context.Context) (string, error) {
	var list *struct {
		count, index uint32
		first        wlanInterface
	}
	if rc, _, _ := wlanEnum.Call(s.handle, 0, uintptr(unsafe.Pointer(&list))); rc != 0 {
		return "", windows.Errno(rc)
	}
	if list == nil {
		return "", windows.ERROR_INVALID_DATA
	}
	defer wlanFree.Call(uintptr(unsafe.Pointer(list)))
	for _, nic := range unsafe.Slice(&list.first, list.count) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if nic.state != wlanConnected {
			continue
		}
		var n uint32
		var conn *wlanConnection
		if rc, _, _ := wlanQuery.Call(s.handle, uintptr(unsafe.Pointer(&nic.id)), wlanCurrentConnection, 0, uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&conn)), 0); rc != 0 {
			return "", windows.Errno(rc)
		}
		if conn == nil {
			return "", windows.ERROR_INVALID_DATA
		}
		defer wlanFree.Call(uintptr(unsafe.Pointer(conn)))
		if uintptr(n) < unsafe.Sizeof(*conn) || conn.state != wlanConnected {
			return "", windows.ERROR_INVALID_DATA
		}
		id := nic.id
		s.active.Store(&id)
		return conn.name()
	}
	s.active.Store(nil)
	return "", nil
}

func (c *wlanConnection) name() (string, error) {
	// DOT11_SSID is length-delimited bytes, not a UTF-16 profile name or
	// localized console output. Don't guess a code page for arbitrary bytes:
	// a lossy conversion could trigger a rule for a different network.
	if c.length > uint32(len(c.ssid)) {
		return "", windows.ERROR_INVALID_DATA
	}
	b := c.ssid[:c.length]
	if !utf8.Valid(b) {
		return "", nil
	}
	return string(b), nil
}
