package e2e

import (
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/log"
)

// Exercise the patched dependency directly: a killed process cannot report
// its own test exit code, and the exact overlap in a live reload varies.
func TestReloadAccessPolicy(t *testing.T) {
	skip, allow, deny := inbound.SkipAuthPrefixes(), inbound.AllowedIPs(), inbound.DisAllowedIPs()
	defer inbound.PatchAccessLists(&skip, &allow, &deny)
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}
	peer := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	other := []netip.Prefix{netip.MustParsePrefix("::1/128")}
	var empty []netip.Prefix
	inbound.PatchAccessLists(&peer, &peer, &other)
	// Neither setters nor getters may leak the backing arrays to callers.
	peer[0], other[0] = other[0], peer[0]
	inbound.AllowedIPs()[0] = peer[0]
	inbound.DisAllowedIPs()[0] = other[0]
	inbound.SkipAuthPrefixes()[0] = peer[0]
	if ok, bypass := inbound.RemoteAccess(addr); !ok || !bypass {
		t.Fatal("published access policy was mutable")
	}
	peer[0], other[0] = other[0], peer[0]
	inbound.SetDisAllowedIPs(peer)
	if ok, bypass := inbound.RemoteAccess(addr); ok || bypass {
		t.Fatal("deny must win over allow and skip-auth")
	}
	inbound.SetDisAllowedIPs(nil)
	if ok, bypass := inbound.RemoteAccess(addr); !ok || !bypass {
		t.Fatal("partial update lost the unchanged lists")
	}
	inbound.PatchAccessLists(&empty, &peer, &empty)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 4096 {
			// One generation allows the peer with auth, the other denies
			// it. No generation allows unauthenticated access.
			inbound.PatchAccessLists(&peer, &peer, &peer)
			inbound.PatchAccessLists(&empty, &peer, &empty)
		}
	})
	for range 8192 {
		if _, bypass := inbound.RemoteAccess(addr); bypass {
			t.Error("listener combined two policy generations")
			break
		}
	}
	wg.Wait()
}

type testMapper struct {
	resolver.Enhancer
	name string
}

func (m *testMapper) FindHostByIP(netip.Addr) (string, bool) { return m.name, true }
func (m *testMapper) IsFakeIP(netip.Addr) bool               { return true }

func TestReloadMapperAndLogLevel(t *testing.T) {
	defer resolver.DefaultHostMapper.Store(resolver.DefaultHostMapper.Load())
	defer log.SetLevel(log.Level())
	ip := netip.MustParseAddr("198.18.0.4")
	const name = "fake.invalid"
	resolver.DefaultHostMapper.Store(&testMapper{name: name})
	if host, ok := resolver.FindHostByIP(ip); !ok || host != name || !resolver.IsFakeIP(ip) {
		t.Fatal("mapper not published")
	}
	log.SetLevel(log.ERROR)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 4096 {
			resolver.DefaultHostMapper.Store(&testMapper{name: name})
			log.SetLevel(log.WARNING)
			resolver.DefaultHostMapper.Store(nil)
			log.SetLevel(log.ERROR)
		}
	})
	for i := range 8192 {
		host, ok := resolver.FindHostByIP(ip)
		if (ok && host != name) || (!ok && host != "") {
			t.Error("inconsistent mapper result")
			break
		}
		if level := log.Level(); level != log.WARNING && level != log.ERROR {
			t.Error("invalid log level")
			break
		}
		if i%128 == 0 {
			log.Debugln("reload probe")
		}
	}
	wg.Wait()
	if host, ok := resolver.FindHostByIP(ip); ok || host != "" || resolver.IsFakeIP(ip) {
		t.Fatal("disabled DNS retained a fake-IP mapper")
	}
}
