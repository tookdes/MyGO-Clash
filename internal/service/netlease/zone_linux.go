//go:build linux

package netlease

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	firewallName  = "org.fedoraproject.FirewallD1"
	zoneInterface = firewallName + ".zone."
	firewallPath  = dbus.ObjectPath("/org/fedoraproject/FirewallD1")
	busPath       = "/run/dbus/system_bus_socket"
)

var errBusServiceInactive = errors.New("netlease: system bus service inactive")

// ZoneLease is serialized by the host's existing coalescing worker. Its
// independent lock survives listener reloads but not the owner's SIGKILL.
type ZoneLease struct {
	lock    *os.File
	journal zoneJournal
}

func linkIndex(name string) (int, error) {
	links, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, link := range links {
		if link.Name == name {
			return link.Index, nil
		}
	}
	return 0, nil
}

// SnapshotDevice is called before releasing the listener lock. Never trust
// a name taken from an old delayed callback, or a non-TUN replacement.
func SnapshotDevice(name string) (Device, error) {
	if name == "" {
		return Device{}, nil
	}
	idx, err := linkIndex(name)
	if err != nil {
		return Device{}, err
	}
	d := Device{Name: name, Index: idx}
	if !validDevice(d) {
		return Device{}, errDeviceChanged
	}
	b, err := os.ReadFile(filepath.Join("/sys/class/net", name, "tun_flags"))
	if err != nil {
		return Device{}, errDeviceChanged
	}
	flags, err := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 32)
	if err != nil || flags&unix.IFF_TUN == 0 {
		return Device{}, errDeviceChanged
	}
	return d, nil
}

// Close is for a retiring owner (process shutdown or one-shot sweep).
// A TUN-off request alone is not retirement if the journal is unresolved.
func (z *ZoneLease) Close() {
	if z.lock != nil {
		_ = z.lock.Close()
		z.lock = nil
	}
	z.journal = zoneJournal{}
}

func zoneJournalPath(dir string) string {
	if dir == "" {
		dir = standaloneDir
	}
	return filepath.Join(dir, "firewalld.json")
}

func (z *ZoneLease) Sync(parent context.Context, dir string, want Device) error {
	if parent.Err() != nil {
		return parent.Err()
	}
	if z.lock == nil {
		if want == (Device{}) {
			if _, err := os.Lstat(zoneJournalPath(dir)); errors.Is(err, os.ErrNotExist) {
				return nil
			} else if err != nil {
				return err
			}
		}
		lock, l, err := acquireResource(dir, true)
		if err != nil {
			return err
		}
		z.lock = lock
		z.journal = zoneJournal{path: l.path, scope: l.scope, index: linkIndex}
	}
	defer z.releaseIfRetired()
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	service, err := connectService(ctx, firewallName, firewallPath)
	if err != nil {
		if errors.Is(err, errBusServiceInactive) {
			if _, statErr := os.Lstat(z.journal.path); errors.Is(statErr, os.ErrNotExist) {
				return nil
			}
		}
		return err
	}
	defer service.conn.Close()
	return z.journal.reconcile(ctx, &firewall{service}, want)
}

func (z *ZoneLease) releaseIfRetired() {
	if _, err := os.Lstat(z.journal.path); errors.Is(err, os.ErrNotExist) {
		z.Close()
	}
}

func recoverZone(dir string) error {
	var z ZoneLease
	defer z.Close()
	return z.Sync(context.Background(), dir, Device{})
}

type firewall struct{ *systemService }

type systemService struct {
	conn   *dbus.Conn
	object dbus.BusObject
	id     string
}

// Do not use the calling user's bus address or activate a sleeping service.
// Dial, authentication, Hello and all calls share a hard deadline. Pin each
// method to the unique owner so a restart cannot redirect a pending write.
func connectService(ctx context.Context, name string, path dbus.ObjectPath) (*systemService, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "unix", busPath)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ECONNREFUSED) {
		return nil, errBusServiceInactive
	}
	if err != nil {
		return nil, err
	}
	return authenticateService(ctx, raw, name, path)
}

func authenticateService(ctx context.Context, raw net.Conn, name string, path dbus.ObjectPath) (*systemService, error) {
	if deadline, ok := ctx.Deadline(); ok {
		if err := raw.SetDeadline(deadline); err != nil {
			raw.Close()
			return nil, err
		}
	}
	conn, err := dbus.NewConn(raw, dbus.WithContext(ctx))
	if err != nil {
		raw.Close()
		return nil, err
	}
	fail := func(err error) (*systemService, error) { conn.Close(); return nil, err }
	if err := conn.Auth([]dbus.Auth{dbus.AuthExternal("0")}); err != nil {
		return fail(err)
	}
	if err := conn.Hello(); err != nil {
		return fail(err)
	}
	var owner, id string
	bus := conn.BusObject()
	if err := bus.CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", dbus.FlagNoAutoStart, name).Store(&owner); err != nil {
		var e dbus.Error
		if errors.As(err, &e) && e.Name == "org.freedesktop.DBus.Error.NameHasNoOwner" {
			return fail(errBusServiceInactive)
		}
		return fail(err)
	}
	if err := bus.CallWithContext(ctx, "org.freedesktop.DBus.GetId", dbus.FlagNoAutoStart).Store(&id); err != nil {
		return fail(err)
	}
	if !strings.HasPrefix(owner, ":") || len(owner) > 255 || len(id) != 32 {
		return fail(errors.New("netlease: invalid system bus identity"))
	}
	return &systemService{conn: conn, object: conn.Object(owner, path), id: id + owner}, nil
}

func (f *firewall) owner() string { return f.id }

func (f *firewall) zone(ctx context.Context, name string) (string, error) {
	var result string
	err := f.object.CallWithContext(ctx, zoneInterface+"getZoneOfInterface", dbus.FlagNoAutoStart, name).Store(&result)
	return result, err
}

func (f *firewall) add(ctx context.Context, name string) error {
	return f.change(ctx, "addInterface", name)
}

func (f *firewall) remove(ctx context.Context, name string) error {
	return f.change(ctx, "removeInterface", name)
}

func (f *firewall) change(ctx context.Context, method, name string) error {
	var result string
	err := f.object.CallWithContext(ctx, zoneInterface+method, dbus.FlagNoAutoStart, trusted, name).Store(&result)
	if err != nil {
		var e dbus.Error
		if errors.As(err, &e) && e.Name == "org.freedesktop.DBus.Error.AccessDenied" {
			return errZoneDenied
		}
		if errors.As(err, &e) && e.Name == firewallName+".Exception" && (strings.HasPrefix(e.Error(), "ZONE_ALREADY_SET:") || strings.HasPrefix(e.Error(), "ZONE_CONFLICT:")) {
			return errZoneConflict
		}
		return err
	}
	if result != trusted {
		return errZoneAmbiguous
	}
	return nil
}
