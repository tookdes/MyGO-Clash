package sysproxy

import (
	"context"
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
	// Different macOS services share the same preferences store. Serialize
	// the final ownership read, UUID check and setter, not the read-back.
	networkWrite sync.Mutex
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

// Set explicitly takes over the current route or releases the lease.
func (l *Lease) Set(p Proxy) error {
	return l.set(context.Background(), p, nil, false)
}

// Repair reasserts a guarded route without adopting a competing client's
// settings as the restoration point. New targets still need a snapshot.
func (l *Lease) Repair(p Proxy) error {
	return l.set(context.Background(), p, nil, true)
}

// Restore joins all native work before returning. The quit callbacks can
// share one deadline rather than starting a fresh native budget on retry.
func (l *Lease) Restore(ctx context.Context) error {
	return l.set(ctx, Proxy{}, nil, false)
}

// UpdateBypass is not a takeover. Compare the full native settings, not
// just Get's lossy endpoint, before applying a new bypass list.
func (l *Lease) UpdateBypass(previous Proxy, bypass []string) error {
	if !previous.Enabled || previous.PAC != "" {
		return errors.New("bypass requires a manual proxy")
	}
	p := previous
	p.Bypass = bypass
	return l.set(context.Background(), p, &previous, false)
}

func (l *Lease) beginOperation(ctx context.Context) func() {
	if b, ok := l.os.(*networkBackend); ok && b.begin != nil {
		return b.begin(ctx)
	}
	if b, ok := l.os.(*desktopBackend); ok {
		return b.beginOperation(ctx)
	}
	return func() {}
}

func (l *Lease) set(ctx context.Context, p Proxy, previous *Proxy, repair bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l == nil {
		if previous != nil {
			cur, err := Get()
			if err != nil {
				return err
			}
			if !previous.Matches(cur) {
				return errExternalChange
			}
		}
		return Set(p)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	defer l.beginOperation(ctx)()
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
		key       target
		from, to  value
		attempted bool
	}
	var steps []step
	network, mac := l.os.(*networkBackend)
	var snapshot []value
	if mac {
		snapshot = make([]value, len(keys))
		errs := network.forServices(keys, true, func(i int) error {
			var err error
			snapshot[i], err = network.read(keys[i])
			return err
		})
		if err := errors.Join(errs...); err != nil {
			return err
		}
	}
	bindingsChanged := false
	// A bypass edit alone is independent. Only a displaced leased route
	// on the same service is evidence of a competing configuration.
	replaced := make(map[target]bool)
	var editedDomains []int
	for n, k := range keys {
		var cur value
		if mac {
			cur = snapshot[n]
		} else if cur, err = l.os.read(k); err != nil {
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
		if previous != nil && cur != want {
			expected, err := l.os.plan(k, cur, *previous)
			if err != nil {
				return err
			}
			// A matching address alone is not ownership. On macOS the
			// bypass field may have been unchanged at takeover, so also
			// accept a leased route on that same service.
			owned := ok && old[i].owns(cur)
			if !ok && k.Field == domains {
				route := k.identity()
				route.Field = web
				if b, linux := l.os.(*desktopBackend); linux {
					owned = b.ownsRoute(k.Service, *previous, old)
				} else if j, found := index[route]; found {
					owned = old[j].Written.Server == previous.Host && old[j].Written.Port == previous.Port
				}
			}
			if cur != expected || !owned {
				return errExternalChange
			}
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
			} else if repair && cur != want {
				// Never claim an external value as Prior: a crash before
				// the write must leave it untouched.
				if k.Field == domains {
					editedDomains = append(editedDomains, i)
				} else {
					c.Original = old[i].Original
					key := k.identity()
					key.Field = domains
					replaced[key] = true
				}
			}
			next[i] = c
		} else if cur != want {
			next = append(next, c)
		}
		if cur != want {
			steps = append(steps, step{key: k, from: cur, to: want})
		}
	}
	// Linux plans mode last, after domains. Decide only once all route
	// keys have been checked; new targets keep their own first snapshot.
	for _, i := range editedDomains {
		if replaced[next[i].Target.identity()] {
			next[i].Original = old[i].Original
		}
	}
	if len(steps) == 0 && !bindingsChanged {
		return nil
	}
	if err = l.save(next); err != nil {
		return fmt.Errorf("save local proxy backup: %w", err)
	}
	apply := func(i int) error {
		s := &steps[i]
		var err error
		s.attempted, err = l.replace(s.key, s.from, s.to)
		return err
	}
	if mac {
		writes := make([]target, len(steps))
		for i, s := range steps {
			writes[i] = s.key
		}
		err = errors.Join(network.forServices(writes, true, apply)...)
	} else {
		for i := range steps {
			if err = apply(i); err != nil {
				break
			}
		}
	}
	if err != nil {
		// A failed setter may have taken effect. Join in-flight services
		// before renewing the budget, then undo only attempted steps.
		defer l.beginOperation(ctx)()
		var rollback error
		for _, r := range slices.Backward(steps) {
			if r.attempted {
				rollback = errors.Join(rollback, l.undo(r.key, r.to, r.from))
			}
		}
		if rollback == nil {
			rollback = l.save(old)
		}
		return errors.Join(err, rollback)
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
	_, mac := l.os.(*networkBackend)
	if mac {
		l.networkWrite.Lock()
	}
	cur, err := l.os.read(k)
	if err == nil && cur != from {
		err = errExternalChange
	}
	if err == nil {
		attempted = true
		err = l.os.write(k, to)
	}
	if mac {
		l.networkWrite.Unlock()
	}
	if err != nil {
		return attempted, err
	}
	return true, l.verify(k, to)
}

func (l *Lease) writeVerified(k target, to value) error {
	if err := l.os.write(k, to); err != nil {
		return err
	}
	return l.verify(k, to)
}

func (l *Lease) verify(k target, to value) error {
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
	if original, owned := c.restoreValue(cur); owned && original != cur {
		_, err = l.replace(k, cur, original)
		return err
	}
	return nil
}

func (l *Lease) restore(changes []change) error {
	if len(changes) == 0 {
		return nil
	}
	b, mac := l.os.(*networkBackend)
	keys := make([]target, len(changes))
	errs := make([]error, len(changes))
	for i, c := range changes {
		keys[i] = c.Target
		if mac && c.Target.ServiceID != "" {
			keys[i], errs[i] = b.resolve(c.Target)
		}
	}
	restoreOne := func(i int) error {
		if errs[i] != nil {
			return errs[i]
		}
		key := keys[i]
		cur, err := l.os.read(key)
		if err != nil {
			return err
		}
		original, owned := changes[i].restoreValue(cur)
		if owned && cur != original {
			_, err = l.replace(key, cur, original)
		} else if mac && key.ServiceID != "" && b.confirm != nil {
			// A no-write retirement also needs a current binding.
			err = b.confirm(key)
		}
		return err
	}
	if mac {
		errs = b.forServices(keys, false, restoreOne)
	} else {
		for i := range changes {
			errs[i] = restoreOne(i)
		}
	}
	var pending []change
	for i, err := range errs {
		if err != nil {
			pending = append(pending, changes[i])
		}
	}
	return errors.Join(errors.Join(errs...), l.save(pending))
}
