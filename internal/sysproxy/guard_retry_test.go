package sysproxy

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestWakeQueuedDuringGuardWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := new(Guard)
		defer g.Stop()
		want := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}
		started, release := make(chan struct{}), make(chan struct{})
		writes := 0
		g.watchWith(want, time.Hour, func() (Proxy, error) { return Proxy{}, nil }, func(Proxy) error {
			writes++
			if writes == 1 {
				close(started)
				<-release
			}
			return nil
		}, nil)
		g.CheckOnWake()
		<-started
		g.CheckOnWake()
		close(release)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if writes != 2 {
			t.Fatal("wake lost behind a native write", writes)
		}
	})
}

func TestGuardWakeWithoutTunOrNotification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := new(Guard)
		want := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}
		writes := 0
		g.watchWith(want, time.Hour, func() (Proxy, error) {
			return Proxy{Enabled: true, Host: "127.0.0.1", Port: 9999}, nil
		}, func(got Proxy) error {
			if !want.Matches(got) {
				t.Error("restored the competing proxy")
			}
			writes++
			return nil
		}, nil)
		defer g.Stop()
		for range 5 {
			g.CheckOnWake()
		}
		synctest.Wait()
		time.Sleep(300 * time.Millisecond)
		synctest.Wait()
		if writes != 1 {
			t.Fatal("missed resume or failed to coalesce", writes)
		}
		g.CheckOnWake()
		synctest.Wait()
		time.Sleep(300 * time.Millisecond)
		synctest.Wait()
		if writes != 1 {
			t.Fatal("resume bypassed cooldown")
		}
		g.Stop()
		g.CheckOnWake()
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if writes != 1 {
			t.Fatal("resume revived disabled guard")
		}
	})
}

func TestGuardRetryRecoveryAndStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		want := Proxy{Enabled: true, Host: "localhost", Port: 7897, Bypass: []string{"local"}}
		var readCount atomic.Int32
		writes, warnings, fixes := 0, 0, 0
		g := Guard{OnFail: func(error) { warnings++ }, OnRepair: func(Proxy) { fixes++ }}
		defer g.Stop()
		busy := errors.New("busy")
		g.watchWith(want, time.Second, func() (Proxy, error) {
			reads := readCount.Add(1)
			switch reads {
			case 13:
				return Proxy{}, nil // recovery
			case 14:
				cur := want
				cur.Bypass = []string{"external"}
				return cur, nil
			}
			if reads < 13 {
				return Proxy{}, busy
			}
			return Proxy{}, nil
		}, func(Proxy) error {
			writes++
			if writes > 1 {
				return busy
			}
			return nil
		}, nil)
		synctest.Wait()
		for i, seconds := range []int{1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 60, 60, 60, 1, 1, 1, 1, 1, 1} {
			time.Sleep(time.Duration(seconds)*time.Second - time.Millisecond)
			synctest.Wait()
			if reads := int(readCount.Load()); reads != i {
				t.Fatalf("early check: got %d, want %d", reads, i)
			}
			time.Sleep(time.Millisecond)
			synctest.Wait()
			if int(readCount.Load()) != i+1 {
				t.Fatalf("missing check %d", i+1)
			}
		}
		if warnings != 2 || fixes != 1 || writes != 6 {
			t.Fatalf("warnings=%d fixes=%d writes=%d", warnings, fixes, writes)
		}
		g.Stop()
		time.Sleep(time.Hour)
		synctest.Wait()
		if readCount.Load() != 19 {
			t.Fatal("guard retried after Stop")
		}
	})
}

// Wait lets us inspect a quiescent worker but does not publish changes
// made by the test to the next timer tick. Model the OS as shared state.
type guardFixture struct {
	current       atomic.Pointer[Proxy]
	reads, writes atomic.Int32
}

func (f *guardFixture) set(p Proxy) { f.current.Store(&p) }
func (f *guardFixture) read() (Proxy, error) {
	f.reads.Add(1)
	return *f.current.Load(), nil
}
func (f *guardFixture) write(p Proxy) error {
	f.writes.Add(1)
	f.set(p)
	return nil
}

// Exercise three simulated days on system proxy alone. Lose the event
// feed on day two, then rely solely on the normal five-second poll.
func TestGuardLongSessionWithoutTun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		want := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}
		changes := make(chan struct{}, 1)
		var os guardFixture
		os.set(want)
		replacements := []Proxy{{}, {Enabled: true, Host: "localhost", Port: 9999}, {Enabled: true, PAC: "http://example.invalid/other.pac"}}
		guard := Guard{OnContention: func() { t.Error("isolated hourly repairs reported as contention") }}
		guard.watchWith(want, 5*time.Second, os.read, os.write, func(context.Context) <-chan struct{} { return changes })
		defer guard.Stop()
		synctest.Wait()
		for hour := 0; hour < 72; hour++ {
			time.Sleep(time.Hour - 6*time.Second)
			synctest.Wait()
			os.set(replacements[hour%len(replacements)])
			switch {
			case hour < 24:
				changes <- struct{}{}
			case hour == 24:
				close(changes)
			}
			time.Sleep(6 * time.Second)
			synctest.Wait()
			current, writes := *os.current.Load(), int(os.writes.Load())
			if !want.Matches(current) || writes != hour+1 {
				t.Fatalf("hour %d: proxy=%+v writes=%d", hour+1, current, writes)
			}
		}
		guard.Stop()
		before := os.reads.Load()
		os.set(Proxy{})
		time.Sleep(time.Hour)
		synctest.Wait()
		if os.reads.Load() != before || os.current.Load().Enabled {
			t.Fatal("guard re-enabled a manually disabled proxy")
		}
	})
}

func TestGuardSlowContentionKeepsRepairing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		want := Proxy{Enabled: true, Host: "localhost", Port: 7897}
		cur := want
		changes := make(chan struct{}, 1)
		writes, warnings := 0, 0
		g := Guard{OnContention: func() { warnings++ }}
		defer g.Stop()
		g.watchWith(want, 5*time.Second, func() (Proxy, error) { return cur, nil }, func(p Proxy) error {
			writes++
			cur = p
			changes <- struct{}{} // healthy self-notification
			return nil
		}, func(context.Context) <-chan struct{} { return changes })
		synctest.Wait()
		others := []Proxy{{}, {Enabled: true, Host: "other", Port: 8080}, {Enabled: true, PAC: "http://other/pac"}}
		for i := range 16 {
			cur = others[i%len(others)]
			changes <- struct{}{}
			time.Sleep(250 * time.Millisecond)
			synctest.Wait()
			// At 31s intervals the fifth repair warns, then the fifteenth.
			if writes != i+1 || !want.Matches(cur) || warnings != (i+6)/10 {
				t.Fatalf("repair %d: writes=%d warnings=%d current=%+v", i+1, writes, warnings, cur)
			}
			time.Sleep(31*time.Second - 250*time.Millisecond)
			synctest.Wait()
		}
		g.Stop()
		cur = Proxy{}
		changes <- struct{}{}
		time.Sleep(time.Minute)
		synctest.Wait()
		if writes != 16 || cur.Enabled {
			t.Fatal("guard continued after Stop")
		}
	})
}

func TestGuardTemporaryContention(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Guard
		events := make(chan struct{}, 1)
		writes := 0
		g.OnFail = func(error) { t.Error("a busy app is not an OS write failure") }
		g.watchWith(Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}, time.Hour,
			func() (Proxy, error) { return Proxy{}, nil },
			func(Proxy) error {
				writes++
				if writes <= 6 {
					return context.Canceled
				}
				return nil
			}, func(context.Context) <-chan struct{} { return events })
		defer g.Stop()
		events <- struct{}{}
		time.Sleep(7 * time.Second)
		synctest.Wait()
		if writes != 7 {
			t.Fatalf("lost repair after temporary contention: %d attempts", writes)
		}
	})
}

func TestGuardEventBurstAndFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		want := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}
		other := Proxy{Enabled: true, Host: "other", Port: 8888}
		var os guardFixture
		os.set(want)
		events := make(chan struct{}, 1)
		notify := func() {
			select {
			case events <- struct{}{}:
			default:
			}
		}
		var g Guard
		g.watchWith(want, 5*time.Second, os.read, func(p Proxy) error {
			_ = os.write(p)
			notify() // our own update also signals a change
			return nil
		}, func(context.Context) <-chan struct{} { return events })
		defer g.Stop()
		synctest.Wait()
		advance := func(d time.Duration) {
			time.Sleep(d)
			synctest.Wait()
		}
		for i, changed := range []Proxy{{}, other, {Enabled: true, PAC: "http://example.invalid/pac"}} {
			os.set(changed)
			for range 3 {
				notify()
				synctest.Wait()
			}
			advance(300 * time.Millisecond)
			if writes, cur := int(os.writes.Load()), *os.current.Load(); writes != i+1 || !want.Matches(cur) {
				t.Fatalf("repair %d: writes=%d current=%+v", i, writes, cur)
			}
			advance(1100 * time.Millisecond)
			if writes, reads := int(os.writes.Load()), int(os.reads.Load()); writes != i+1 || reads != 2*(i+1) {
				t.Fatal("notification loop", reads, writes)
			}
		}
		os.set(other)
		advance(5 * time.Second) // missed notification
		if os.writes.Load() != 4 || !want.Matches(*os.current.Load()) {
			t.Fatal("no fallback check")
		}
		g.Stop()
		os.set(other)
		notify()
		advance(time.Minute)
		if os.writes.Load() != 4 {
			t.Fatal("repaired after stop")
		}
	})
}

func TestGuardContentionBacksOffWithoutGivingUp(t *testing.T) {
	for _, mode := range []string{"poll", "notify"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				want := Proxy{Enabled: true, Host: "localhost", Port: 7897}
				other := Proxy{Enabled: true, Host: "other", Port: 8888}
				interval := time.Second
				var events chan struct{}
				if mode == "notify" {
					interval = time.Hour
					events = make(chan struct{}, 1)
				}
				notify := func() {
					select {
					case events <- struct{}{}:
					default:
					}
				}
				var warnings atomic.Int32
				g := Guard{
					OnContention: func() { warnings.Add(1) },
					OnFail:       func(error) { t.Error("successful repairs reported as failures") },
				}
				defer g.Stop()
				var os guardFixture
				os.set(other)
				g.watchWith(want, interval, os.read, func(p Proxy) error {
					_ = os.write(p)
					notify() // our own write
					return nil
				}, func(context.Context) <-chan struct{} { return events })
				advance := func(d time.Duration) {
					time.Sleep(d)
					synctest.Wait()
				}
				for burst := 1; burst <= 2; burst++ {
					for i, seconds := range []int{1, 1, 1, 1, 1, 2, 4, 8, 15, 15} {
						os.set(other)
						notify()
						synctest.Wait()
						d := time.Duration(seconds) * time.Second
						if i == 0 && events != nil {
							d = 250 * time.Millisecond
						}
						before := os.writes.Load()
						advance(d - time.Millisecond)
						if os.writes.Load() != before {
							t.Fatalf("repair %d ignored cooldown %v", i+1, d)
						}
						advance(time.Millisecond)
						if os.writes.Load() != before+1 || !want.Matches(*os.current.Load()) {
							t.Fatalf("guard stopped at repair %d", i+1)
						}
					}
					if warnings := int(warnings.Load()); warnings != burst {
						t.Fatalf("got %d contention warnings after %d bursts", warnings, burst)
					}
					if burst == 1 {
						advance(time.Minute) // a quiet period resets the cooldown
					}
				}
				os.set(other)
				notify()
				synctest.Wait()
				start := time.Now()
				g.Stop()
				if time.Since(start) != 0 {
					t.Fatal("Stop waited for the cooldown")
				}
				advance(time.Hour)
				if os.writes.Load() != 20 || !other.Matches(*os.current.Load()) {
					t.Fatal("pending repair survived Stop")
				}
			})
		})
	}
}

type changingLAN struct {
	*fakeOS
	onRead func()
}

func (b *changingLAN) read(k target) (value, error) {
	v, err := b.fakeOS.read(k)
	if b.onRead != nil {
		b.onRead()
		b.onRead = nil
	}
	return v, err
}

func (b *changingLAN) plan(_ target, _ value, p Proxy) (value, error) {
	if p.PAC != "" {
		return value{Flags: 5, PAC: p.PAC}, nil
	}
	return value{Flags: 3, Server: p.Server(), Bypass: strings.Join(p.Bypass, ";")}, nil
}

func TestBypassUpdateAndRestoreRecheckOwnership(t *testing.T) {
	for _, scenario := range []string{"owned", "released", "bypass", "server", "restore race", "bypass race"} {
		t.Run(scenario, func(t *testing.T) {
			l, os := fakeLease(t)
			b := &changingLAN{fakeOS: os}
			l.os = b
			k := target{Field: "LAN"}
			b.keys = []target{k}
			p := Proxy{Enabled: true, Host: "localhost", Port: 7897, Bypass: []string{"old"}}
			if err := l.Set(p); err != nil {
				t.Fatal(err)
			}
			external := value{Flags: 3, Server: "corp:80", Bypass: "corp"}
			switch scenario {
			case "owned":
				if err := l.UpdateBypass(p, []string{"new"}); err != nil || b.current[k].Bypass != "new" {
					t.Fatal(err, b.current[k])
				}
				if err := l.Set(Proxy{}); err != nil || b.current[k] != (value{}) {
					t.Fatal(err, b.current[k])
				}
				return
			case "released":
				same := b.current[k]
				if err := l.Set(Proxy{}); err != nil {
					t.Fatal(err)
				}
				b.current[k] = same
				if err := l.UpdateBypass(p, []string{"new"}); !errors.Is(err, errExternalChange) || b.writes != 2 {
					t.Fatal("matching unowned endpoint modified", err, b.writes)
				}
				return
			case "bypass":
				external.Server = p.Server()
				b.current[k] = external
			case "server":
				b.current[k] = external
			default:
				b.onRead = func() { b.current[k] = external }
			}
			var err error
			if scenario == "restore race" {
				err = l.Set(Proxy{})
			} else {
				err = l.UpdateBypass(p, []string{"new"})
			}
			if !errors.Is(err, errExternalChange) || b.writes != 1 || b.current[k] != external {
				t.Fatal(err, b.writes, b.current[k])
			}
			if scenario == "restore race" {
				if err := l.Set(Proxy{}); err != nil || b.writes != 1 {
					t.Fatal("retry overwrote external route", err)
				}
			}
		})
	}
}
