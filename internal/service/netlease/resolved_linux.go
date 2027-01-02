//go:build linux

package netlease

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const resolveService = "org.freedesktop.resolve1"
const resolveLink = resolveService + ".Link"

type resolvedServer struct {
	Family  int32
	Address []byte
}
type resolvedDomain struct {
	Name      string
	RouteOnly bool
}
type resolvedSettings struct {
	Servers      []resolvedServer
	Domains      []resolvedDomain
	DefaultRoute bool
}

func (s resolvedSettings) matches(want []resolvedServer) bool {
	return s.DefaultRoute && len(s.Domains) == 1 && s.Domains[0] == (resolvedDomain{".", true}) &&
		slices.EqualFunc(s.Servers, want, func(a, b resolvedServer) bool { return a.Family == b.Family && slices.Equal(a.Address, b.Address) })
}

// The non-persistent TUN fd remains open throughout this operation. resolved
// drops per-link settings on RTM_DELLINK, including on SIGKILL. No process
// can outlive the generation and run a delayed `resolvectl revert <name>`.
func configureLinkDNS(name string, index int, servers []netip.Addr) error {
	if len(servers) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	svc, err := connectService(ctx, resolveService, "/org/freedesktop/resolve1")
	if errors.Is(err, errBusServiceInactive) {
		return nil
	} // no systemd-resolved
	if err != nil {
		return fmt.Errorf("netlease: connect to resolved: %w", err)
	}
	defer svc.conn.Close()
	var path dbus.ObjectPath
	// A just-created link may not have reached resolved's netlink reader yet.
	// Retry only this explicit pre-write refusal, never a timed-out write.
	for attempt := 0; ; attempt++ {
		err = svc.object.CallWithContext(ctx, resolveService+".Manager.GetLink", dbus.FlagNoAutoStart, int32(index)).Store(&path)
		if err == nil {
			break
		}
		var e dbus.Error
		if attempt >= 3 || !errors.As(err, &e) || e.Name != resolveService+".NoSuchLink" {
			return fmt.Errorf("netlease: resolve TUN link: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After((25 * time.Millisecond) << attempt):
		}
	}
	link := svc.conn.Object(svc.object.Destination(), path)
	var desired []resolvedServer
	for _, addr := range servers {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.Zone() != "" {
			return errors.New("netlease: invalid link resolver")
		}
		family := int32(unix.AF_INET)
		if addr.Is6() {
			family = unix.AF_INET6
		}
		desired = append(desired, resolvedServer{family, addr.AsSlice()})
	}
	return applyLinkDNS(ctx, Device{name, index}, desired, linkIndex, func() (resolvedSettings, error) { return readLinkDNS(ctx, link) }, func(method string, payload any) error {
		return link.CallWithContext(ctx, resolveLink+"."+method, dbus.FlagNoAutoStart, payload).Err
	})
}

func readLinkDNS(ctx context.Context, link dbus.BusObject) (resolvedSettings, error) {
	var props map[string]dbus.Variant
	var s resolvedSettings
	if err := link.CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", dbus.FlagNoAutoStart, resolveLink).Store(&props); err != nil {
		return s, err
	}
	for key, dst := range map[string]any{"DNS": &s.Servers, "Domains": &s.Domains, "DefaultRoute": &s.DefaultRoute} {
		v, ok := props[key]
		if !ok || v.Store(dst) != nil {
			return s, fmt.Errorf("netlease: missing or invalid resolved link property %s", key)
		}
	}
	return s, nil
}

func applyLinkDNS(ctx context.Context, dev Device, desired []resolvedServer, index func(string) (int, error), read func() (resolvedSettings, error), write func(string, any) error) error {
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		idx, err := index(dev.Name)
		if err != nil {
			return err
		}
		if idx != dev.Index || idx <= 0 {
			return errDeviceChanged
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	before, err := read()
	if err != nil {
		return err
	}
	if before.matches(desired) {
		return nil
	}
	if len(before.Servers) != 0 || len(before.Domains) != 0 {
		return errors.New("netlease: refusing to replace existing per-link DNS")
	}
	// Publish the catch-all only after the servers are in place. On any
	// failure the caller closes this exclusive TUN, not an unrelated link.
	for _, op := range []struct {
		name  string
		value any
	}{
		{"SetDNS", desired}, {"SetDefaultRoute", true}, {"SetDomains", []resolvedDomain{{".", true}}},
	} {
		if err := check(); err != nil {
			return err
		}
		if err := write(op.name, op.value); err != nil {
			return fmt.Errorf("netlease: resolved %s: %w", op.name, err)
		}
	}
	if err := check(); err != nil {
		return err
	}
	after, err := read()
	if err != nil {
		return err
	}
	if !after.matches(desired) {
		return errors.New("netlease: resolved link DNS readback mismatch")
	}
	return nil
}
