package sysproxy

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestGuardFencesReadWithoutRestartingWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Guard
		defer g.Stop()
		generation := 1 // only used by the serial read/write loop
		var reads, writes atomic.Int32
		bind := func() func(Proxy) error {
			before := generation
			return func(Proxy) error {
				if generation != before {
					return context.Canceled
				}
				writes.Add(1)
				return nil
			}
		}
		read := func() (Proxy, error) {
			if reads.Add(1) == 1 {
				generation++
			}
			return Proxy{}, nil
		}
		g.watchBound(Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}, 5*time.Second, read, bind, nil)
		synctest.Wait()
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if r, w := reads.Load(), writes.Load(); w != 0 || r != 1 {
			t.Fatal("used a stale observation", r, w)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if r, w := reads.Load(), writes.Load(); w != 1 || r != 2 {
			t.Fatal("fresh observation was not used", r, w)
		}
	})
}
