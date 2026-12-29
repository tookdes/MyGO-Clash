package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

// A native value is deliberately not Proxy: the latter loses the WinINet
// bitmask, protocol-specific servers and inactive fields. On macOS each
// network service and protocol is a separate unit of ownership.
type target struct {
	Service, Field string
	ServiceID      string `json:",omitempty"` // macOS Setup UUID; absent in legacy leases
}

// A name is only a lookup key for records made without a stable binding.
func (k target) identity() target {
	if k.ServiceID != "" {
		k.Service = ""
	}
	return k
}

type value struct {
	Flags               uint32 // raw WinINet flags, including auto-detect
	Port                int    // per-protocol port on macOS
	Server, Bypass, PAC string
}
type change struct {
	Target            target
	Original, Written value
	// A crash while changing modes may leave either of these two values.
	Prior *value `json:",omitempty"`
}

type backend interface {
	targets(Proxy) ([]target, error)
	read(target) (value, error)
	plan(target, value, Proxy) (value, error)
	write(target, value) error
}

// Lease stores a write-ahead record local to the OS user. It is never a
// settings or backup item. Release is idempotent, including after a crash.
type Lease struct {
	mu     sync.Mutex
	path   string
	sealer *secure.Sealer
	os     backend
}

func NewLease(dir string, s *secure.Sealer) *Lease {
	b := nativeBackend()
	if b == nil {
		return nil
	}
	return &Lease{path: filepath.Join(dir, "system-proxy.bin"), sealer: s, os: b}
}

const leaseLabel = "system-proxy/v1/" + runtime.GOOS

func (l *Lease) load() ([]change, error) {
	buf, err := l.sealer.ReadFile(l.path, leaseLabel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read local proxy backup: %w", err)
	}
	var changes []change
	if err = json.Unmarshal(buf, &changes); err != nil || len(changes) == 0 {
		return nil, errors.New("invalid local proxy backup")
	}
	return changes, nil
}

func (l *Lease) save(changes []change) error {
	if len(changes) == 0 {
		err := os.Remove(l.path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	buf, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	return l.sealer.WriteFile(l.path, buf, leaseLabel)
}

func (c change) owns(v value) bool {
	return v == c.Written || (c.Prior != nil && v == *c.Prior)
}

// Bypass, auto-detect and stale inactive WinINet fields must not strand
// applications on a dead local port. All active routes must still match.
func (c change) restoreValue(cur value) (value, bool) {
	if c.owns(cur) {
		return c.Original, true
	}
	if c.Target.Field == "LAN" {
		for _, v := range []*value{&c.Written, c.Prior} {
			if v == nil {
				continue
			}
			match := *v
			// INTERNET_PER_CONN_FLAGS also carries an independent auto-detect
			// setting. Never leave the local endpoint behind for such an edit.
			const manual, pac, autoDetect uint32 = 0x2, 0x4, 0x8
			// A partial LAN write may leave the previous, disabled string
			// in the OS. It does not change where requests are routed.
			switch v.Flags & (manual | pac) {
			case manual:
				match.PAC = cur.PAC
			case pac:
				match.Server = cur.Server
			}
			match.Bypass = cur.Bypass
			match.Flags = (match.Flags &^ autoDetect) | (cur.Flags & autoDetect)
			if match == cur {
				out := c.Original
				// Never activate an edited, inactive endpoint upon release.
				if cur.PAC != v.PAC && out.Flags&pac == 0 {
					out.PAC = cur.PAC
				}
				if cur.Server != v.Server && out.Flags&manual == 0 {
					out.Server = cur.Server
				}
				if cur.Bypass != v.Bypass {
					out.Bypass = cur.Bypass
				}
				if cur.Flags != v.Flags {
					out.Flags = (out.Flags &^ autoDetect) | (cur.Flags & autoDetect)
				}
				return out, true
			}
		}
	}
	return value{}, false
}

var errExternalChange = errors.New("system proxy changed externally; leaving it untouched")

// Set serializes the guard with the ordinary switches. An explicit guard
// repair captures any new external value as the new restoration point.
func (l *Lease) Set(p Proxy) error {
	if l == nil {
		return Set(p)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.os.(*networkBackend); ok && b.begin != nil {
		end := b.begin()
		defer end()
	}
	old, err := l.load()
	if err != nil {
		return err
	}
	if !p.Enabled {
		return l.restore(old)
	}
	keys, err := l.os.targets(p)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("no proxy target available")
	}
	index := make(map[target]int, len(old))
	var bound []string
	for i, c := range old {
		index[c.Target.identity()] = i
		if c.Target.ServiceID != "" {
			bound = append(bound, c.Target.Service)
		}
	}
	// Never downgrade an existing binding on a mode switch. A missing
	// service stays in next without blocking independent targets.
	keys = slices.DeleteFunc(keys, func(k target) bool {
		return k.ServiceID == "" && slices.ContainsFunc(bound, func(name string) bool {
			return strings.EqualFold(name, k.Service)
		})
	})
	if len(keys) == 0 {
		return errServiceIdentity
	}
	next := append([]change(nil), old...)
	type step struct {
		key      target
		from, to value
	}
	var steps []step
	bindingsChanged := false
	for _, k := range keys {
		cur, err := l.os.read(k)
		if err != nil {
			return err
		}
		want, err := l.os.plan(k, cur, p)
		if err != nil {
			return err
		}
		c := change{Target: k, Original: cur, Written: want}
		i, ok := index[k.identity()]
		if !ok && k.ServiceID != "" {
			// Upgrade an exact-name legacy entry, never a different UUID.
			i, ok = index[target{Service: k.Service, Field: k.Field}]
		}
		if ok {
			if old[i].Target != k {
				bindingsChanged = true
			}
			if original, owned := old[i].restoreValue(cur); owned {
				c.Original = original
				if cur != want {
					c.Prior = &cur
				}
			}
			next[i] = c
		} else if cur != want {
			next = append(next, c)
		}
		if cur != want {
			steps = append(steps, step{k, cur, want})
		}
	}
	if len(steps) == 0 && !bindingsChanged {
		return nil
	}
	if err = l.save(next); err != nil {
		return fmt.Errorf("save local proxy backup: %w", err)
	}
	for i, s := range steps {
		attempted, err := l.replace(s.key, s.from, s.to)
		if err != nil {
			// A setter can fail after the OS has already changed. Include
			// that step, but never roll back an intervening external edit.
			// Give rollback a fresh, bounded command budget. The original
			// operation may have exhausted its deadline midway through.
			if b, ok := l.os.(*networkBackend); ok && b.begin != nil {
				defer b.begin()()
			}
			var rollback error
			if !attempted {
				i--
			}
			for j := i; j >= 0; j-- {
				r := steps[j]
				rollback = errors.Join(rollback, l.undo(r.key, r.to, r.from))
			}
			if rollback == nil {
				rollback = l.save(old)
			}
			return errors.Join(err, rollback)
		}
	}
	// Once a switch commits, a later change back to the previous endpoint
	// is external, not a second endpoint we may silently take down.
	dirty := false
	for i := range next {
		if next[i].Prior != nil && slices.Contains(keys, next[i].Target) {
			next[i].Prior = nil
			dirty = true
		}
	}
	if dirty {
		return l.save(next)
	}
	return nil
}

// Recheck immediately before writing; verify the observed result rather
// than publishing an optimistic success from the OS call alone.
func (l *Lease) replace(k target, from, to value) (attempted bool, err error) {
	cur, err := l.os.read(k)
	if err != nil {
		return false, err
	}
	if cur != from {
		return false, errExternalChange
	}
	return true, l.writeVerified(k, to)
}

func (l *Lease) writeVerified(k target, to value) error {
	if err := l.os.write(k, to); err != nil {
		return err
	}
	got, err := l.os.read(k)
	if err != nil {
		return err
	}
	if got != to {
		return errors.New("system proxy read-back differs from the requested settings")
	}
	return nil
}

func (l *Lease) undo(k target, from, to value) error {
	if b, ok := l.os.(*networkBackend); ok && k.ServiceID != "" {
		var err error
		k, err = b.resolve(k)
		if err != nil {
			return err
		}
	}
	cur, err := l.os.read(k)
	if err != nil {
		return err
	}
	c := change{Target: k, Written: from, Original: to}
	if original, owned := c.restoreValue(cur); owned {
		return l.writeVerified(k, original)
	}
	return nil
}

func (l *Lease) restore(changes []change) error {
	if len(changes) == 0 {
		return nil
	}
	var pending []change
	var failures error
	for _, c := range changes {
		key := c.Target
		var err error
		if b, ok := l.os.(*networkBackend); ok && key.ServiceID != "" {
			key, err = b.resolve(key)
		}
		// A missing name can mean a rename. Keep the original entry for
		// retry on any resolution or networksetup error.
		var cur value
		if err == nil {
			cur, err = l.os.read(key)
		}
		if err == nil {
			original, owned := c.restoreValue(cur)
			if cur != c.Original && owned {
				err = l.writeVerified(key, original)
			} else if b, ok := l.os.(*networkBackend); ok && key.ServiceID != "" && b.confirm != nil {
				// Even a no-write retirement needs a current binding: the name
				// may have changed hands while restoring earlier services.
				err = b.confirm(key)
			}
		}
		if err != nil {
			pending = append(pending, c)
			failures = errors.Join(failures, err)
		}
	}
	return errors.Join(failures, l.save(pending))
}
