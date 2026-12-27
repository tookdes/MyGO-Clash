package corehost

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// bind and start bracket ApplyConfig: providers need not be populated until
// ApplyConfig returns. Never leave a worker polling a superseded provider.
type sequenceManager struct {
	mu     sync.Mutex
	groups []*sequenceGroup
	cancel context.CancelFunc
	wg     sync.WaitGroup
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
		m.wg.Wait()
		m.cancel = nil
	}
	for _, g := range m.groups {
		g.mu.Lock()
		g.closed = true
		g.current = nil
		g.mu.Unlock()
	}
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

// Commit one round atomically in configured order, not completion order.
// A provider replacement or passive failure invalidates an in-flight result.
func (g *sequenceGroup) check(ctx context.Context) {
	type trial struct {
		n     *sequenceNode
		proxy C.Proxy
		epoch uint64
		delay uint16
		err   error
	}
	g.mu.Lock()
	g.refresh(false)
	var batch []trial
	for _, n := range g.nodes {
		if n.Present {
			batch = append(batch, trial{n: n, proxy: n.proxy, epoch: n.epoch})
		}
	}
	g.unlock()
	var wg sync.WaitGroup
	workers := min(6, len(batch))
	for i := range workers {
		wg.Go(func() {
			for j := i; j < len(batch) && ctx.Err() == nil; j += workers {
				b := &batch[j]
				c, cancel := context.WithTimeout(ctx, time.Duration(g.rule.TimeoutMs)*time.Millisecond)
				b.delay, b.err = b.proxy.URLTest(c, g.rule.TestURL, nil)
				cancel()
			}
		})
	}
	wg.Wait()
	g.mu.Lock()
	defer g.unlock()
	if ctx.Err() != nil || g.closed {
		return
	}
	g.refresh(false)
	for _, b := range batch {
		n := b.n
		if n.epoch != b.epoch {
			continue
		}
		if b.err != nil {
			g.fail(n)
		} else {
			n.Hits++
			n.Failures, n.DelayMs = 0, int(b.delay)
			n.Healthy = true
		}
	}
	g.choose("probe")
}
