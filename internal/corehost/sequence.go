package corehost

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// bind and start bracket ApplyConfig: providers need not be populated until
// ApplyConfig returns. Never leave a worker polling a superseded provider.
type sequenceManager struct {
	mu        sync.Mutex
	groups    []*sequenceGroup
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	outbounds [32]byte
}

type sequenceHealth struct {
	status  coreapi.SequenceNodeStatus
	kind    C.AdapterType
	addr    string
	info    C.ProxyInfo
	current bool
	passive sequencePassive
}

// Bind before ApplyConfig makes the new groups visible. Never copy an old
// adapter or worker into the new configuration. A change to the actual
// outbound definitions (including credentials) requires fresh checks;
// changes to DNS, mesh routes and listeners do not.
func (m *sequenceManager) inherit(old *sequenceManager, raw string) {
	if len(m.groups) == 0 {
		return
	}
	cfg, err := yamlx.Parse([]byte(raw))
	if err != nil {
		return
	}
	data, err := json.Marshal([]any{cfg.Slice("proxies"), cfg.Map("proxy-providers"), cfg.Slice("proxy-groups")})
	if err != nil {
		return
	}
	m.outbounds = sha256.Sum256(data)
	if old == nil || old.outbounds != m.outbounds {
		return
	}
	old.mu.Lock()
	defer old.mu.Unlock()
	for _, g := range m.groups {
		for _, prev := range old.groups {
			if !reflect.DeepEqual(g.rule, prev.rule) {
				continue
			}
			// A file path in the config hash says nothing about its current
			// credentials. Only carry over members from other providers.
			files := make(map[string]bool)
			for _, provider := range g.Providers() {
				if provider.VehicleType() == P.File {
					files[provider.Name()] = true
				}
			}
			prev.mu.Lock()
			prev.refresh(false)
			g.resume = make(map[string]sequenceHealth)
			for _, n := range prev.nodes {
				if p := n.proxy; p != nil && n.Present {
					info := p.ProxyInfo()
					if !files[info.ProviderName] {
						g.resume[n.Name] = sequenceHealth{n.SequenceNodeStatus, p.Type(), p.Addr(), info, n == prev.current, n.passive}
					}
				}
			}
			prev.unlock()
			break
		}
	}
}

func (m *sequenceManager) bind(cfg *config.Config, rules []coreapi.Sequence) error {
	var groups []*sequenceGroup
	seen := make(map[string]bool)
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if cfg.Proxies[r.Group] == nil {
			continue
		} // keep an orphaned preference editable after a profile update
		p, ok := cfg.Proxies[r.Group].(*adapter.Proxy)
		if !ok {
			return fmt.Errorf("sequence: incompatible group %q", r.Group)
		}
		s, ok := p.Adapter().(*outboundgroup.Selector)
		if !ok || seen[r.Group] {
			return fmt.Errorf("sequence: invalid or duplicate select group %q", r.Group)
		}
		seen[r.Group] = true
		if r.TestURL == "" {
			r.TestURL = C.DefaultTestURL
		}
		u, err := url.Parse(r.TestURL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("sequence: invalid test URL for %q", r.Group)
		}
		if r.IntervalSec <= 0 || r.IntervalSec > 86400 {
			r.IntervalSec = 30
		}
		if r.TimeoutMs <= 0 || r.TimeoutMs > 60000 {
			r.TimeoutMs = 5000
		}
		if r.MaxFailures <= 0 {
			r.MaxFailures = 2
		}
		if r.RecoverHits <= 0 {
			r.RecoverHits = 2
		}
		g := &sequenceGroup{Selector: s, rule: r, wake: make(chan struct{}, 1), reason: "pending"}
		g.byName = make(map[string]*sequenceNode)
		for _, name := range r.Order {
			if name != "" && g.byName[name] == nil {
				n := &sequenceNode{}
				n.Name = name
				g.nodes = append(g.nodes, n)
				g.byName[name] = n
			}
		}
		// A legacy empty rule still has to claim and reject its traffic.
		groups = append(groups, g)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
	for _, g := range groups {
		// The same *adapter.Proxy is already referenced by nested groups.
		cfg.Proxies[g.rule.Group].(*adapter.Proxy).ProxyAdapter = g
	}
	m.groups = groups
	return nil
}

func (m *sequenceManager) start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil || len(m.groups) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	for _, g := range m.groups {
		// Providers expose versions, not notifications. Observe membership
		// without touching providers or running probes on unchanged snapshots.
		m.wg.Go(func() {
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					g.mu.Lock()
					g.refresh(false)
					g.unlock()
				}
			}
		})
		m.wg.Go(func() {
			for ctx.Err() == nil {
				g.check(ctx)
				select {
				case <-ctx.Done():
					return
				case <-g.wake:
				case <-time.After(time.Duration(g.rule.IntervalSec) * time.Second):
				}
			}
		})
	}
}

func (m *sequenceManager) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

func (m *sequenceManager) stopLocked() {
	if m.cancel != nil {
		m.cancel()
	}
	for _, g := range m.groups {
		g.mu.Lock()
		g.closed = true
		g.current = nil
		g.releaseWaiters()
		g.mu.Unlock()
	}
	m.wg.Wait()
	m.cancel = nil
	m.groups = nil
}

func (m *sequenceManager) status() []coreapi.SequenceStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]coreapi.SequenceStatus, 0, len(m.groups))
	for _, g := range m.groups {
		g.mu.Lock()
		g.refresh(false)
		s := coreapi.SequenceStatus{Group: g.rule.Group, Current: g.name(), Reason: g.reason}
		for _, n := range g.nodes {
			s.Nodes = append(s.Nodes, n.SequenceNodeStatus)
		}
		g.unlock()
		out = append(out, s)
	}
	return out
}

func (m *sequenceManager) selectTemporary(group, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, g := range m.groups {
		if g.rule.Group == group {
			return g.selectTemporary(name)
		}
	}
	return errors.New("sequence: group not active")
}

func (m *sequenceManager) probe(group string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, g := range m.groups {
		if g.rule.Group == group {
			g.requestCheck()
			return nil
		}
	}
	return errors.New("sequence: group not active")
}

func (g *sequenceGroup) requestCheck() {
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

// Scheduled checks commit atomically. On cold start only, publish the
// completed prefix in configured order: a fast backup must not outrank a
// pending primary, and a slow backup must not hold up a verified primary.
func (g *sequenceGroup) check(ctx context.Context) {
	type trial struct {
		n     *sequenceNode
		proxy C.Proxy
		epoch uint64
		delay uint16
		err   error
		done  bool
	}
	g.mu.Lock()
	g.refresh(false)
	// This snapshot already covers any request queued before capture.
	select {
	case <-g.wake:
	default:
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	g.cancelRound = cancel
	startup := g.reason == "pending"
	g.resume = nil // never reuse old health on subsequent provider updates
	var batch []trial
	for _, n := range g.nodes {
		if n.Present {
			batch = append(batch, trial{n: n, proxy: n.proxy, epoch: n.epoch})
		}
	}
	g.unlock()
	// A provider replacement or passive failure invalidates an in-flight
	// result. Each trial is consumed once, under g.mu, even on early release.
	commit := func(b *trial) {
		n := b.n
		if n.epoch != b.epoch {
			return
		}
		if b.err != nil {
			g.fail(n)
		} else {
			n.Hits++
			// A URL test only clears probe failures, never business dial failures.
			n.Failures, n.DelayMs = n.passive.failures, int(b.delay)
			n.Healthy = true
		}
	}
	prefix := 0
	publish := func(j int) {
		g.mu.Lock()
		defer g.unlock()
		batch[j].done = true
		if j != prefix || g.closed || ctx.Err() != nil {
			return
		}
		g.refresh(false)
		if ctx.Err() != nil {
			return
		}
		for prefix < len(batch) && batch[prefix].done {
			b := &batch[prefix]
			commit(b)
			prefix++
			// Earlier failures alone cannot decide the round. Only run the
			// selection scan when this prefix has a verified candidate.
			if g.current == nil && b.n.Healthy {
				g.choose("probe")
			}
		}
	}
	var wg sync.WaitGroup
	workers := min(6, len(batch))
	for i := range workers {
		wg.Go(func() {
			for j := i; j < len(batch) && ctx.Err() == nil; j += workers {
				b := &batch[j]
				c, cancel := context.WithTimeout(ctx, time.Duration(g.rule.TimeoutMs)*time.Millisecond)
				b.delay, b.err = b.proxy.URLTest(c, g.rule.TestURL, nil)
				cancel()
				if startup {
					publish(j)
				}
			}
		})
	}
	wg.Wait()
	g.mu.Lock()
	defer g.unlock()
	g.refresh(false)
	g.cancelRound = nil
	if ctx.Err() != nil || g.closed {
		return
	}
	for i := prefix; i < len(batch); i++ {
		commit(&batch[i])
	}
	g.choose("probe")
}
