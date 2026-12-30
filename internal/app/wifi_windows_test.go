package app

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWiFiNativeSSID(t *testing.T) {
	var c wlanConnection
	if unsafe.Offsetof(c.ssid) != 524 || unsafe.Sizeof(wlanInterface{}) != 532 {
		t.Fatal("wrong WLAN ABI")
	}
	for _, name := range []string{" \u516c\u53f8 Wi-Fi ", "My BSSID Network", "A\x00B", "12345678901234567890123456789012"} {
		c.length = uint32(copy(c.ssid[:], name))
		if got, err := c.name(); err != nil || got != name {
			t.Fatal(got, err)
		}
	}
	c.length = 33
	if _, err := c.name(); err == nil {
		t.Fatal("invalid length")
	}
	c.length, c.ssid[0] = 1, 0xff
	if got, _ := c.name(); got != "" {
		t.Fatal("matched invalid UTF-8")
	}
}

func TestWiFiNativeEvents(t *testing.T) {
	s := &wlanSession{handle: 42}
	s.changed = make(chan struct{}, 1)
	id := windows.GUID{Data1: 3}
	s.active.Store(&id)
	wlanFeeds.Store(s.handle, s)
	defer wlanFeeds.Delete(s.handle)
	send := func(code uint32, id windows.GUID) { wlanNotify(&wlanEvent{wlanACM, code, id}, s.handle) }
	send(7, id)
	if len(s.changed) != 0 {
		t.Fatal("background scan")
	}
	send(21, windows.GUID{})
	if s.left.Load() {
		t.Fatal("unrelated interface disconnect")
	}
	send(21, id)
	send(10, id)
	if !s.left.Load() || len(s.changed) != 1 {
		t.Fatal("coalesced rejoin lost")
	}
	<-s.changed
	wlanFeeds.Delete(s.handle)
	send(10, id)
	if len(s.changed) != 0 {
		t.Fatal("callback after close")
	}
}
