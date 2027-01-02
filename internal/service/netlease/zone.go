package netlease

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

// An interface name is a firewalld key, not an identity. Pin the kernel
// index before queuing work, and the bus + unique daemon before issuing it.
type Device struct {
	Name  string
	Index int
}

func validDevice(d Device) bool {
	return d.Index > 0 && len(d.Name) > 0 && len(d.Name) < 16 && utf8.ValidString(d.Name) && d.Name != "." && d.Name != ".." &&
		!strings.ContainsAny(d.Name, "/:\x00 \t\r\n+*?")
}

const (
	trusted      = "trusted"
	zoneAdding   = "adding"
	zoneOwned    = "owned"
	zoneRemoving = "removing"
	zoneReused   = "reused"
)

var (
	errZoneAmbiguous = errors.New("netlease: ambiguous firewalld interface ownership")
	errZoneDenied    = errors.New("netlease: D-Bus denied firewalld change")
	errZoneConflict  = errors.New("netlease: existing firewalld assignment left unchanged")
	errDeviceChanged = errors.New("netlease: TUN device identity changed")
)

type zoneRecord struct {
	Version              int
	Scope, Daemon, State string
	Device               Device
}

type zoneAPI interface {
	owner() string
	zone(context.Context, string) (string, error)
	add(context.Context, string) error
	remove(context.Context, string) error
}

type zoneJournal struct {
	path, scope string
	live        bool // this process has continuously held the original ownership lock
	// Zero means the kernel confirmed that this name is absent. Never
	// conflate a failed enumeration with a disappeared interface.
	index func(string) (int, error)
}

func (j zoneJournal) load() (zoneRecord, error) {
	var r zoneRecord
	f, err := openJournal(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return r, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if len(b) > 4096 || d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF ||
		r.Version != 1 || r.Scope != j.scope || !validDevice(r.Device) || r.Daemon == "" ||
		(r.State != zoneAdding && r.State != zoneOwned && r.State != zoneRemoving && r.State != zoneReused) {
		return zoneRecord{}, errors.New("netlease: invalid or foreign firewalld journal")
	}
	return r, nil
}

func (j zoneJournal) save(r zoneRecord) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return secure.WriteFileAtomic(j.path, data, 0600)
}

func (j zoneJournal) clear() error {
	err := os.Remove(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Caller holds the independent zone lock. Keep a receipt until a fresh
// query shows absence, even if a command timed out or the daemon restarted.
func (j *zoneJournal) reconcile(ctx context.Context, api zoneAPI, want Device) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r, err := j.load()
	if err != nil {
		return err
	}
	if r.Version != 0 {
		current, err := api.zone(ctx, r.Device.Name)
		if err != nil {
			return err
		}
		if current == trusted {
			if r.State != zoneOwned || r.Daemon != api.owner() {
				return errZoneAmbiguous
			}
			idx, err := j.index(r.Device.Name)
			if err != nil {
				return err
			}
			if idx != 0 && idx != r.Device.Index {
				// A confirmed same-name TUN reopen in this process keeps the
				// existing binding. Never infer a transfer on a recovery sweep:
				// even if a foreign replacement later disappears, stay fenced.
				if want.Name == r.Device.Name && want.Index == idx && j.live {
					r.Device = want
					return j.save(r)
				}
				r.State = zoneReused
				return errors.Join(errDeviceChanged, j.save(r))
			}
			if r.Device == want && idx == want.Index {
				return nil
			}
			// An acknowledged remove followed by a crash must not turn into
			// authority to remove another program's subsequent assignment.
			r.State = zoneRemoving
			if err := j.save(r); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return errors.Join(err, j.restoreOwned(r))
			}
			removeErr := api.remove(ctx, r.Device.Name)
			if errors.Is(removeErr, errZoneDenied) {
				// No request reached the daemon. It is safe to retry later.
				return errors.Join(removeErr, j.restoreOwned(r))
			}
			after, checkErr := api.zone(ctx, r.Device.Name)
			if checkErr != nil || after == trusted {
				return errors.Join(errZoneAmbiguous, removeErr, checkErr)
			}
		}
		if err := j.clear(); err != nil {
			return err
		}
	}
	j.live = false
	if want == (Device{}) {
		return nil
	}
	if !validDevice(want) || api.owner() == "" {
		return errDeviceChanged
	}
	baseline, err := api.zone(ctx, want.Name)
	if err != nil {
		return err
	}
	// A preexisting membership is never ours, even in the desired zone.
	if baseline == trusted {
		return nil
	}
	if baseline != "" {
		return errZoneConflict
	}
	idx, err := j.index(want.Name)
	if err != nil {
		return err
	}
	if idx != want.Index {
		return errDeviceChanged
	}
	r = zoneRecord{Version: 1, Scope: j.scope, Daemon: api.owner(), Device: want, State: zoneAdding}
	if err := j.save(r); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, j.clear())
	}
	if err := api.add(ctx, want.Name); err != nil {
		if errors.Is(err, errZoneConflict) || errors.Is(err, errZoneDenied) {
			return errors.Join(err, j.clear())
		}
		return err // unknown commit: a matching membership is not an ACK
	}
	if err := j.restoreOwned(r); err != nil {
		return err
	}
	j.live = true
	after, err := api.zone(ctx, want.Name)
	if err != nil {
		return err
	}
	if after != trusted {
		return errors.Join(errors.New("netlease: firewalld did not confirm trust"), j.clear())
	}
	return nil
}

func (j zoneJournal) restoreOwned(r zoneRecord) error {
	r.State = zoneOwned
	return j.save(r)
}
