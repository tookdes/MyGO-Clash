package corehost

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

// A controllable URLTest and per-node dial counters distinguish routing
// through the allowed node from an early refusal. No sockets.
type startupNode struct {
	*sequenceFake
	release                chan struct{}
	result                 error
	probes, dials, packets atomic.Int32
}

func newStartupNode(name string) *startupNode {
	return &startupNode{sequenceFake: &sequenceFake{name: name, kind: C.Trojan}, release: make(chan struct{})}
}

func (n *startupNode) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	n.probes.Add(1)
	select {
	case <-n.release:
		return 10, n.result
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

type startupConn struct{ C.Conn }
type startupPacket struct{ C.PacketConn }

func (*startupConn) NeedHandshake() bool             { return false }
func (*startupConn) AppendToChains(C.ProxyAdapter)   {}
func (*startupPacket) AppendToChains(C.ProxyAdapter) {}

func (n *startupNode) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	n.dials.Add(1)
	return &startupConn{}, nil
}

func (n *startupNode) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	n.packets.Add(1)
	return &startupPacket{}, nil
}

func startupDial(ctx context.Context, g *sequenceGroup, udp bool) <-chan error {
	done := make(chan error, 1)
	go func() {
		var err error
		if udp {
			_, err = g.ListenPacketContext(ctx, nil)
		} else {
			_, err = g.DialContext(ctx, nil)
		}
		done <- err
	}()
	return done
}

func requireWaiting(t *testing.T, done <-chan error) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-done:
		t.Fatalf("connection refused or routed while still probing: %v", err)
	default:
	}
}

func TestSequenceStartupWaitsForPriority(t *testing.T) {
	for _, tc := range []struct {
		name string
		down bool
	}{{"primary", false}, {"backup", true}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b, slow, other := newStartupNode("a"), newStartupNode("b"), newStartupNode("slow"), newStartupNode("unchecked")
				if tc.down {
					a.result = errors.New("offline")
				}
				m, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{other, b, slow, a}}, "a", "b", "slow")
				defer m.close()
				// The listener can accept a request just before the manager starts.
				done := startupDial(t.Context(), g, tc.down)
				requireWaiting(t, done)
				m.start()
				close(b.release)
				requireWaiting(t, done)
				if g.Now() != "" || m.status()[0].Reason != "pending" || other.probes.Load() != 0 {
					t.Fatal("faster backup bypassed priority or probed unchecked node")
				}
				close(a.release)
				synctest.Wait()
				want := a
				if tc.down {
					want = b
				}
				select {
				case err := <-done:
					if err != nil {
						t.Fatal("wrong route", err)
					}
				default:
					t.Fatal("a slow lower-priority node held up a verified route")
				}
				if g.Now() != want.name || want.probes.Load() != 1 || want.dials.Load()+want.packets.Load() != 1 || other.dials.Load()+other.packets.Load() != 0 {
					t.Fatal("invalid route or replay")
				}
			})
		})
	}
}

func TestSequenceStartupFirstFailureIsNotAnOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := newStartupNode("first"), newStartupNode("next")
		a.result = errors.New("first failed")
		m, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{a, b}}, a.name, b.name)
		defer m.close()
		m.start()
		done := startupDial(t.Context(), g, false)
		close(a.release)
		requireWaiting(t, done)
		if s := m.status()[0]; s.Reason != "pending" || s.Nodes[0].Failures != 1 {
			t.Fatalf("remaining candidate was not considered: %+v", s)
		}
		close(b.release)
		if err := <-done; err != nil || b.dials.Load() != 1 || a.dials.Load() != 0 {
			t.Fatal("verified backup did not resume the request", err)
		}
	})
}

func TestSequenceStartupBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primary, slow := newStartupNode("primary"), newStartupNode("slow")
		m, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{primary, slow}}, primary.name, slow.name)
		defer m.close()
		m.start()
		const count = 128
		var requests [count]<-chan error
		for i := range requests {
			requests[i] = startupDial(t.Context(), g, i%2 != 0)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		short := startupDial(ctx, g, false)
		synctest.Wait()
		time.Sleep(200 * time.Millisecond)
		if err := <-short; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("caller deadline ignored", err)
		}
		if primary.dials.Load()+primary.packets.Load() != 0 || primary.probes.Load() != 1 || slow.probes.Load() != 1 {
			t.Fatal("unverified dial or per-request probing")
		}
		close(primary.release)
		synctest.Wait()
		for _, done := range requests {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatal("burst did not resume immediately")
			}
		}
		close(slow.release)
		synctest.Wait()
		if primary.dials.Load() != count/2 || primary.packets.Load() != count/2 || primary.probes.Load() != 1 || slow.dials.Load()+slow.packets.Load() != 0 || len(g.wake) != 0 {
			t.Fatal("duplicate work or wrong target")
		}
		for _, n := range m.status()[0].Nodes {
			if n.Hits != 1 || !n.Healthy {
				t.Fatal("startup results missing or counted twice", n)
			}
		}
	})
}

func TestSequenceStartupSharedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newStartupNode("slow")
		m, g := sequenceFixture(t, &sequenceProvider{members: []C.Proxy{p}}, p.name)
		defer m.close()
		g.rule.TimeoutMs = 60000
		m.start()
		start := time.Now()
		first := startupDial(t.Context(), g, false)
		requireWaiting(t, first)
		time.Sleep(3 * time.Second)
		second := startupDial(t.Context(), g, true)
		requireWaiting(t, second)
		for _, done := range []<-chan error{first, second} {
			if err := <-done; !errors.Is(err, errSequencePending) || time.Since(start) != 4*time.Second {
				t.Fatalf("waiting not bounded per group: %v after %s", err, time.Since(start))
			}
		}
		if _, err := g.DialContext(t.Context(), nil); !errors.Is(err, errSequencePending) || time.Since(start) != 4*time.Second {
			t.Fatal("retries extended the startup grace period", err)
		}
		if p.dials.Load()+p.packets.Load() != 0 || m.status()[0].Reason != "pending" {
			t.Fatal("grace expiry was mistaken for a health result")
		}
		close(p.release)
		synctest.Wait()
		if _, err := g.DialContext(t.Context(), nil); err != nil || p.dials.Load() != 1 {
			t.Fatal("late probe did not recover", err)
		}
	})
}

func TestSequenceStartupFailureAndRetirement(t *testing.T) {
	for _, scenario := range []string{"rejected", "retired", "canceled", "changed"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newStartupNode("allowed")
				provider := &sequenceProvider{members: []C.Proxy{p}}
				m, g := sequenceFixture(t, provider, p.name)
				defer m.close()
				m.start()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := startupDial(ctx, g, false)
				requireWaiting(t, done)
				want := errSequenceUnavailable
				switch scenario {
				case "retired":
					m.close()
				case "canceled":
					cancel()
					want = context.Canceled
				case "rejected":
					p.result = errors.New("failed")
					close(p.release)
				case "changed":
					provider.members = []C.Proxy{newStartupNode(p.name)}
					provider.version++
					close(p.release)
				}
				synctest.Wait()
				select {
				case err := <-done:
					if !errors.Is(err, want) {
						t.Fatalf("got %v, want %v", err, want)
					}
				default:
					t.Fatal("stuck waiting after " + scenario)
				}
				if p.dials.Load() != 0 || g.Now() != "" {
					t.Fatal("unverified or retired route used")
				}
				if scenario == "rejected" {
					start := time.Now()
					if _, err := g.DialContext(t.Context(), nil); !errors.Is(err, errSequenceUnavailable) || time.Since(start) != 0 {
						t.Fatal("known outage got a second grace period", err)
					}
				}
			})
		})
	}
}
