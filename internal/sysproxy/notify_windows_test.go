package sysproxy

import (
	"context"
	"crypto/rand"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// Keep WinINet's planning and decoding, but redirect the OS I/O to memory.
// The guard must go through the real lease, including its read-back check.
type isolatedLAN struct {
	lanBackend
	current atomic.Pointer[value]
}

func (b *isolatedLAN) read(target) (value, error) { return *b.current.Load(), nil }
func (b *isolatedLAN) write(_ target, v value) error {
	b.current.Store(&v)
	return nil
}
func (b *isolatedLAN) proxy() Proxy {
	v := b.current.Load()
	return lanProxy(v.Flags, v.Server, v.Bypass, v.PAC)
}

// Exercise a real Windows notification and the complete guard loop, but use
// a private scratch key and an in-memory LAN. Never touch Internet Settings.
func TestWindowsProxyChangeNotification(t *testing.T) {
	path := `Software\MyGO-Clash-Guard-Test-` + rand.Text()
	key, exists, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		key.Close()
		t.Fatal("scratch key already exists")
	}
	defer func() {
		key.Close()
		if err := registry.DeleteKey(registry.CURRENT_USER, path); err != nil {
			t.Error(err)
		}
	}()
	want := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}
	lan := &isolatedLAN{}
	lan.current.Store(&value{Flags: proxyTypeDirect})
	lease, _ := fakeLease(t)
	lease.os = lan
	if err := lease.Set(want); err != nil {
		t.Fatal(err)
	}
	checked := make(chan struct{}, 1)
	fixed := make(chan struct{}, 1)
	stopped := make(chan error, 1)
	g := Guard{OnRepair: func(Proxy) { fixed <- struct{}{} }}
	g.watchWith(want, time.Hour, func() (Proxy, error) {
		p := lan.proxy()
		select {
		case checked <- struct{}{}:
		default:
		}
		return p, nil
	}, lease.Repair, func(ctx context.Context) <-chan struct{} {
		ch := make(chan struct{}, 1)
		go func() { stopped <- notifyLAN(ctx, path, ch) }()
		return ch
	})
	defer func() {
		g.Stop()
		select {
		case err := <-stopped:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("Windows notification listener did not stop")
		}
	}()
	select {
	case <-checked:
	case <-time.After(3 * time.Second):
		t.Fatal("missed initial observation after registering for changes")
	}
	other := value{Flags: proxyTypeDirect | proxyTypeProxy, Server: "other:8888", Bypass: "corp"}
	for i, replacement := range []value{
		{Flags: proxyTypeDirect, Server: want.Server()},
		{Flags: proxyTypeDirect | proxyTypeAutoProxyURL, PAC: "http://example.invalid/proxy.pac"},
		other,
	} {
		lan.current.Store(&replacement)
		if err := key.SetDWordValue("test", uint32(i+1)); err != nil {
			t.Fatal(err)
		}
		select {
		case <-fixed:
			if !want.Matches(lan.proxy()) {
				t.Fatal("wrong repaired endpoint")
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("missed notification %d", i+1)
		}
	}
	g.Stop()
	if err := lease.Set(Proxy{}); err != nil || *lan.current.Load() != (value{Flags: proxyTypeDirect}) {
		t.Fatal("release failed to restore the original route", err)
	}
}
