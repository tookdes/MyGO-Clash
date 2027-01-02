package sysproxy

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestGuardFencesReadWithoutRestartingWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Guard
		defer g.Stop()
		generation, reads, writes := 1, 0, 0
		bind := func() func(Proxy) error {
			before := generation
			return func(Proxy) error {
				if generation != before {
					return context.Canceled
				}
				writes++
				return nil
			}
		}
		read := func() (Proxy, error) {
			reads++
			if reads == 1 {
				generation++
			}
			return Proxy{}, nil
		}
		g.watchBound(Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}, 5*time.Second, read, bind, nil)
		synctest.Wait()
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if writes != 0 || reads != 1 {
			t.Fatal("used a stale observation", reads, writes)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if writes != 1 || reads != 2 {
			t.Fatal("fresh observation was not used", reads, writes)
		}
	})
}
