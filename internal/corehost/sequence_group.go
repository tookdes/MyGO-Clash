package corehost

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/common/callback"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

type sequenceNode struct {
	coreapi.SequenceNodeStatus
	proxy   C.Proxy
	epoch   uint64
	passive sequencePassive
}

type sequencePassive struct {
	failures int
	retryAt  time.Time
}

// A delayed handshake can outlive a switch away and back to the same adapter.
type sequenceDial struct {
	C.Proxy
	route        uint64
	udpAllowed   bool
	recoverEpoch uint64 // zero on the normal, failure-free path
}

type sequenceGroup struct {
	*outboundgroup.Selector
	rule coreapi.Sequence
	wake chan struct{}

	mu          sync.Mutex
	closed      bool
	cancelRound context.CancelFunc
	nodes       []*sequenceNode
	byName      map[string]*sequenceNode
	members     []C.Proxy
	udpAllowed  bool
	current     *sequenceNode
	route       uint64
	reason      string
	retired     []sequenceRoute
	resume      map[string]sequenceHealth // consumed only on initial provider population

	// Only the first pending dial starts a timer. All startup traffic shares
	// that deadline; individual callers can leave earlier without canceling it.
	warmup       context.Context
	finishWarmup context.CancelFunc
}

type sequenceRoute struct {
	name string
	at   time.Time
}

// GroupBase caches an immutable slice until a provider version changes.
// Its empty fallback (normally COMPATIBLE) is never a candidate. Only leaf
// outbounds are eligible: another group could select outside the allowlist.
func (g *sequenceGroup) refresh(touch bool) {
	if g.closed {
		return
	}
	members := g.GetProxies(touch)
	if len(members) == len(g.members) && (len(members) == 0 || &members[0] == &g.members[0]) {
		return
	}
	g.members = members
	present := make(map[string]C.Proxy, len(g.nodes))
	for _, p := range members {
		if p == nil || p == g.EmptyFallback() || p.Type() <= C.LoadBalance {
			continue
		}
		if name := p.Name(); g.byName[name] != nil && present[name] == nil {
			present[name] = p
		}
	}
	// Selector exposes disable-udp only through SupportUDP. Probe it once
	// per membership generation against a UDP-capable leaf. GroupBase is a
	// pointer; ForceSet changes only the local Selector's selected string.
	g.udpAllowed = false
	for _, p := range present {
		if p.SupportUDP() {
			s := *g.Selector
			s.ForceSet(p.Name())
			g.udpAllowed = s.SupportUDP()
			break
		}
	}
	changed, added := false, false
	for _, n := range g.nodes {
		if p := present[n.Name]; p != n.proxy {
			changed = true
			added = added || p != nil
			n.proxy = p
			n.epoch++
			n.passive = sequencePassive{}
			n.SequenceNodeStatus = coreapi.SequenceNodeStatus{Name: n.Name, Present: p != nil}
			if h, ok := g.resume[n.Name]; ok && p != nil {
				delete(g.resume, n.Name)
				if h.kind == p.Type() && h.addr == p.Addr() && h.info == p.ProxyInfo() {
					n.SequenceNodeStatus, n.passive = h.status, h.passive
					if h.current && n.Healthy {
						g.current, g.reason = n, "reload"
					}
				}
			}
		}
	}
	g.choose("provider")
	if !changed {
		return
	}
	// Retire the old generation, including any dials waiting on it. A
	// replacement needs a fresh check even if its name did not change.
	g.releaseWaiters()
	if g.cancelRound != nil {
		g.cancelRound()
	}
	if added || g.cancelRound != nil {
		g.requestCheck()
	}
	if g.current == nil {
		g.reason = "unavailable"
		if len(present) != 0 && (added || g.cancelRound != nil) {
			g.reason = "pending"
		}
	}
}

func (g *sequenceGroup) fail(n *sequenceNode) {
	n.epoch++
	n.Hits, n.DelayMs = 0, 0
	n.Failures++
	if n.Failures >= g.rule.MaxFailures {
		n.Healthy = false
	}
}

func (g *sequenceGroup) name() string {
	if g.current == nil {
		return ""
	}
	return g.current.Name
}

func (g *sequenceGroup) choose(reason string) {
	var next, probation *sequenceNode
	now := time.Now()
	for _, n := range g.nodes {
		if !n.Healthy {
			continue
		}
		// Only preemption of a working route needs consecutive successes.
		if g.current != nil && g.current.Healthy && n != g.current && n.Hits < g.rule.RecoverHits {
			continue
		}
		// An immediate successful recheck is not evidence that business
		// traffic works. Prefer another verified route during probation,
		// but don't strand a group whose only candidate passes its probe.
		if n != g.current && now.Before(n.passive.retryAt) {
			if probation == nil {
				probation = n
			}
			continue
		}
		next = n
		break
	}
	if next == nil {
		next = probation
	}
	if next != nil || reason == "probe" {
		g.releaseWaiters()
	}
	if next == g.current {
		if next == nil && reason == "probe" {
			g.reason = "unavailable"
		}
		return
	}
	g.switchTo(next, reason)
}

// A temporary choice is not a permanent selection. Clear previous probe
// streaks so recovery of a higher priority route must be demonstrated anew.
func (g *sequenceGroup) selectTemporary(name string) error {
	g.mu.Lock()
	defer g.unlock()
	g.refresh(false)
	n := g.byName[name]
	if g.closed || n == nil || !n.Present || !n.Healthy {
		return errSequenceUnavailable
	}
	for _, candidate := range g.nodes {
		if candidate == n {
			break
		}
		candidate.Hits = 0
	}
	if n != g.current {
		g.switchTo(n, "manual")
	}
	return nil
}

func (g *sequenceGroup) switchTo(next *sequenceNode, reason string) {
	old := g.name()
	at := time.Now()
	g.route++
	g.current, g.reason = next, reason
	if next == nil {
		g.reason = "unavailable"
	}
	if old != "" && g.rule.CloseOnSwitch {
		g.retired = append(g.retired, sequenceRoute{old, at})
	}
}

// Closing a transport can block or re-enter the dialer. Never do that
// under the selection lock or in a detached goroutine surviving rebind.
func (g *sequenceGroup) unlock() {
	retired := g.retired
	g.retired = nil
	g.mu.Unlock()
	for _, route := range retired {
		statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
			if sequenceOldChain(c.Info(), g.rule.Group, route.name, route.at) {
				_ = c.Close()
			}
			return true
		})
	}
}

func sequenceOldChain(info *statistic.TrackerInfo, group, old string, at time.Time) bool {
	if !info.Start.Before(at) {
		return false
	}
	// Chains run from the outbound to the outermost group.
	for i := 1; i < len(info.Chain); i++ {
		if info.Chain[i] == group && info.Chain[i-1] == old {
			return true
		}
	}
	return false
}

func (g *sequenceGroup) Unwrap(_ *C.Metadata, touch bool) C.Proxy {
	g.mu.Lock()
	defer g.unlock()
	g.refresh(touch)
	if g.current == nil {
		return nil
	}
	return g.current.proxy
}

func (g *sequenceGroup) Now() string {
	if p := g.Unwrap(nil, false); p != nil {
		return p.Name()
	}
	return ""
}

func (g *sequenceGroup) Set(string) error { return errors.New("sequence: selection is automatic") }
func (g *sequenceGroup) ForceSet(string)  {} // ignore cached manual selection

func (g *sequenceGroup) MarshalJSON() ([]byte, error) {
	data, err := g.Selector.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	fields["now"], _ = json.Marshal(g.Now())
	return json.Marshal(fields)
}

func (g *sequenceGroup) IsL3Protocol(md *C.Metadata) bool {
	p := g.Unwrap(md, false)
	return p != nil && p.IsL3Protocol(md)
}

// Returning false here makes mihomo skip this rule, possibly to DIRECT.
// Claim UDP and reject unsupported packets inside ListenPacketContext.
func (g *sequenceGroup) SupportUDP() bool { return true }

var errSequenceUnavailable = errors.New("sequence: no available allowed node")
var errSequencePending = errors.New("sequence: initial node checks still pending after startup grace period")

// Mihomo budgets five seconds for a dial including retries. Leave time for
// the selected node to connect, even with a much longer configured URL test.
const sequenceStartupGrace = min(C.DefaultTCPTimeout, C.DefaultUDPTimeout) - time.Second

// Called with g.mu held on selection, initial failure, or retirement.
func (g *sequenceGroup) releaseWaiters() {
	if g.finishWarmup != nil {
		g.finishWarmup()
		g.warmup, g.finishWarmup = nil, nil
	}
}

// Only actual connection attempts wait. Unwrap, rule matching and status
// reads must not block, and a failed round must remain fail-closed.
func (g *sequenceGroup) forDial(ctx context.Context) (sequenceDial, error) {
	if err := ctx.Err(); err != nil {
		return sequenceDial{}, err
	}
	g.mu.Lock()
	g.refresh(true)
	if !g.closed && g.current == nil && g.reason == "pending" && len(g.nodes) > 0 {
		if g.warmup == nil {
			g.warmup, g.finishWarmup = context.WithTimeout(context.Background(), sequenceStartupGrace)
		}
		ready := g.warmup.Done()
		g.unlock()
		select {
		case <-ctx.Done():
			return sequenceDial{}, ctx.Err()
		case <-ready:
		}
		g.mu.Lock()
		g.refresh(false) // never reuse an adapter captured before a provider swap
	}
	defer g.unlock()
	if err := ctx.Err(); err != nil {
		return sequenceDial{}, err
	}
	if n := g.current; n != nil {
		d := sequenceDial{Proxy: n.proxy, route: g.route, udpAllowed: g.udpAllowed}
		if n.passive.failures != 0 {
			d.recoverEpoch = n.epoch
		}
		return d, nil
	}
	if !g.closed && g.warmup != nil {
		return sequenceDial{}, errSequencePending
	}
	return sequenceDial{}, errSequenceUnavailable
}

func (g *sequenceGroup) DialContext(ctx context.Context, md *C.Metadata) (C.Conn, error) {
	p, err := g.forDial(ctx)
	if err != nil {
		return nil, err
	}
	c, err := p.DialContext(ctx, md)
	if err != nil {
		g.dialResult(ctx, p, err)
		return nil, err
	}
	c.AppendToChains(g)
	if N.NeedHandshake(c) {
		// The dial context may already be canceled when the first write
		// performs the real handshake. Count it once; never replay payloads.
		c = callback.NewFirstWriteCallBackConn(c, func(err error) {
			g.dialResult(context.Background(), p, err)
		})
	} else {
		g.dialResult(ctx, p, nil)
	}
	return c, nil
}

func (g *sequenceGroup) ListenPacketContext(ctx context.Context, md *C.Metadata) (C.PacketConn, error) {
	p, err := g.forDial(ctx)
	if err != nil {
		return nil, err
	}
	if !p.udpAllowed || !p.SupportUDP() {
		return nil, C.ErrNotSupport
	}
	c, err := p.ListenPacketContext(ctx, md)
	g.dialResult(ctx, p, err)
	if err != nil {
		return nil, err
	}
	c.AppendToChains(g)
	return c, nil
}

// Never replay a failed dial or payload. Only subsequent flows use the new
// route. Coalesce simultaneous requests for an out-of-schedule probe.
func (g *sequenceGroup) dialResult(ctx context.Context, p sequenceDial, err error) {
	if err == nil && p.recoverEpoch == 0 {
		return // no passive streak at dial time; avoid a second lock per flow
	}
	// Cancellation, local close and capability mismatches don't diagnose
	// the route. A transport timeout (including mihomo's dial budget) does.
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, C.ErrNotSupport) {
		return
	}
	g.mu.Lock()
	defer g.unlock()
	n := g.current
	if n == nil || g.route != p.route || n.proxy != p.Proxy {
		return
	}
	if err == nil {
		if n.epoch == p.recoverEpoch { // don't erase a newer failure with a late success
			n.Failures -= n.passive.failures
			n.passive = sequencePassive{}
		}
		return
	}
	n.passive.failures++
	g.fail(n)
	if n.passive.failures >= g.rule.MaxFailures {
		// Back off repeat failures on probation; only a real dial resets it.
		delay := time.Duration(g.rule.IntervalSec) * time.Second << min(n.passive.failures-g.rule.MaxFailures, 8)
		n.passive.retryAt = time.Now().Add(min(delay, 5*time.Minute))
	}
	g.choose("dial")
	g.requestCheck()
}
