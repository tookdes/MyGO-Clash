//go:build linux

package e2e

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/godbus/dbus/v5"
)

// Protocol double within PID 1, not a host resolver. Require each new link
// to be looked up by its own live index. Global writes, Revert and calls
// targeting an old link fail the test instead of silently succeeding.
type testResolved struct {
	mu                 sync.Mutex
	index, round, step int
	path               dbus.ObjectPath
	servers            []busServer
	domains            []busDomain
	defaultRoute       bool
}

type busServer struct {
	Family int32
	Bytes  []byte
}
type busDomain struct {
	Name      string
	RouteOnly bool
}

func (r *testResolved) call(m *dbus.Message) (any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m.Flags&dbus.FlagNoAutoStart == 0 {
		return nil, errors.New("unexpected resolve1 activation")
	}
	link, err := net.InterfaceByName("mygo-ci0")
	if err != nil {
		return nil, err
	}
	member := m.Headers[dbus.FieldMember].Value()
	iface := m.Headers[dbus.FieldInterface].Value()
	path := m.Headers[dbus.FieldPath].Value()
	if member == "GetLink" && iface == "org.freedesktop.resolve1.Manager" && path == dbus.ObjectPath("/org/freedesktop/resolve1") {
		if len(m.Body) != 1 || m.Body[0] != int32(link.Index) || link.Index == r.index {
			return nil, errors.New("resolved pinned to unexpected link")
		}
		r.index = link.Index
		r.round++
		r.step = 0
		r.path = dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/resolve1/link/_3%d", link.Index))
		r.servers = nil
		r.domains = nil
		r.defaultRoute = false
		return r.path, nil
	}
	if path != r.path || link.Index != r.index {
		return nil, errors.New("stale resolved request")
	}
	linkAPI := iface == "org.freedesktop.resolve1.Link"
	r.step++
	switch {
	case member == "GetAll" && iface == "org.freedesktop.DBus.Properties" && (r.step == 1 || r.step == 5):
		if len(m.Body) != 1 || m.Body[0] != "org.freedesktop.resolve1.Link" {
			return nil, errors.New("wrong link properties")
		}
		if r.round == 1 && r.step == 5 {
			// ACK all writes, then return a divergent view to force full
			// failure cleanup after the real routes and rules were added.
			r.domains = nil
		}
		return map[string]dbus.Variant{"DNS": dbus.MakeVariant(r.servers), "Domains": dbus.MakeVariant(r.domains), "DefaultRoute": dbus.MakeVariant(r.defaultRoute)}, nil
	case linkAPI && member == "SetDNS" && r.step == 2:
		return nil, dbus.Store(m.Body, &r.servers)
	case linkAPI && member == "SetDefaultRoute" && r.step == 3:
		return nil, dbus.Store(m.Body, &r.defaultRoute)
	case linkAPI && member == "SetDomains" && r.step == 4:
		return nil, dbus.Store(m.Body, &r.domains)
	default:
		return nil, fmt.Errorf("unexpected resolved operation %v at step %d", member, r.step)
	}
}

func (r *testResolved) mismatchInjected() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.round == 1 && r.step == 5 && len(r.servers) > 0 && r.defaultRoute && len(r.domains) == 0
}

func (r *testResolved) check(t *testing.T, round, index int, addresses []netip.Addr) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.index != index || r.round != round || r.step != 5 || !r.defaultRoute || len(r.domains) != 1 || r.domains[0] != (busDomain{".", true}) || len(r.servers) == 0 {
		t.Fatalf("incomplete link DNS: index=%d round=%d step=%d", r.index, r.round, r.step)
	}
	for _, server := range r.servers {
		ip, ok := netip.AddrFromSlice(server.Bytes)
		if !ok || (ip.Is4() && server.Family != 2) || (ip.Is6() && server.Family != 10) {
			t.Fatal("wrong link DNS family")
		}
		var matched bool
		for _, address := range addresses {
			matched = matched || address.Next() == ip
		}
		if !matched {
			t.Fatal("resolver is not a TUN peer")
		}
	}
}
