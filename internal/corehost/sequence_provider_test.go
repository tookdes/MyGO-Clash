package corehost

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestSequenceProviderGenerations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		provider := &sequenceProvider{}
		m, g := sequenceFixture(t, provider, "a")
		defer m.close()
		g.rule.IntervalSec, g.rule.TimeoutMs = 86400, 60000
		m.start()
		synctest.Wait()
		if _, err := g.forDial(t.Context()); !errors.Is(err, errSequenceUnavailable) {
			t.Fatal(err)
		}
		for i := range 2 {
			n := newStartupNode("a")
			provider.members = []C.Proxy{n}
			provider.version++
			if i == 0 {
				time.Sleep(1500 * time.Millisecond) // no status read or dial
				synctest.Wait()
				if n.probes.Load() != 1 {
					t.Fatal("late provider not observed")
				}
			}
			var burst [32]<-chan error
			for j := range burst {
				burst[j] = startupDial(t.Context(), g, j%2 == 0)
			}
			requireWaiting(t, burst[0])
			if g.Now() != "" || n.probes.Load() != 1 || n.dials.Load()+n.packets.Load() != 0 {
				t.Fatal("unverified replacement or duplicate check")
			}
			close(n.release)
			for _, done := range burst {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			synctest.Wait()
			provider.version++ // same adapter, no new candidate
			time.Sleep(10 * time.Second)
			synctest.Wait()
			if n.probes.Load() != 1 || n.dials.Load()+n.packets.Load() != int32(len(burst)) {
				t.Fatal("probe storm or wrong target")
			}
		}
	})
}

func TestSequenceProviderReplacesSlowProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old, next := newStartupNode("a"), newStartupNode("a")
		provider := &sequenceProvider{members: []C.Proxy{old}}
		m, g := sequenceFixture(t, provider, "a")
		defer m.close()
		g.rule.TimeoutMs = 60000
		m.start()
		synctest.Wait()
		provider.members = []C.Proxy{next}
		provider.version++
		start := time.Now()
		done := startupDial(t.Context(), g, false)
		requireWaiting(t, done)
		if next.probes.Load() != 1 {
			t.Fatal("old round blocked replacement")
		}
		if err := <-done; !errors.Is(err, errSequencePending) || time.Since(start) != sequenceStartupGrace {
			t.Fatal("missing shared deadline", err)
		}
		next.result = errors.New("offline")
		close(next.release)
		synctest.Wait()
		if _, err := g.forDial(t.Context()); !errors.Is(err, errSequenceUnavailable) || next.probes.Load() != 1 || old.dials.Load()+next.dials.Load() != 0 {
			t.Fatal("failed replacement did not stay closed", err)
		}
	})
}
