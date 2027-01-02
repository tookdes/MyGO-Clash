package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func newDelayCheckTestApp(t *testing.T, proxiesHandler, delayHandler http.HandlerFunc) (*App, *startupLauncher) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"pid":42,"features":1,"privileged":true}`)
	})
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
	})
	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"mixed-port":7897,"tun":{"enable":false}}`)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		if proxiesHandler != nil {
			proxiesHandler(w, r)
			return
		}
		fmt.Fprint(w, `{"proxies":{}}`)
	})
	mux.HandleFunc("/proxies/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/delay") && delayHandler != nil {
			delayHandler(w, r)
			return
		}
		http.NotFound(w, r)
	})
	a, l := startupApp(t, mux)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := a.core.Start(ctx, l); err != nil {
		t.Fatal(err)
	}
	return a, l
}

func TestCheckCurrentDelaysBoundedConcurrentAndDeduplicated(t *testing.T) {
	const (
		uniqueNodes = 16
		wantURL     = "https://example.com/generate_204"
		wantTimeout = 2500
	)

	proxiesMap := make(map[string]coreapi.Proxy, uniqueNodes+6)
	for i := range uniqueNodes {
		name := fmt.Sprintf("node-%02d", i)
		proxiesMap[fmt.Sprintf("group-%02d", i)] = coreapi.Proxy{
			Name: fmt.Sprintf("group-%02d", i),
			Type: "Selector",
			Now:  name,
		}
	}
	// Duplicate selections across additional groups.
	for i := range 4 {
		name := fmt.Sprintf("node-%02d", i)
		proxiesMap[fmt.Sprintf("dup-group-%02d", i)] = coreapi.Proxy{
			Name: fmt.Sprintf("dup-group-%02d", i),
			Type: "Selector",
			Now:  name,
		}
	}
	// Empty Now entries must be skipped.
	proxiesMap["leaf-a"] = coreapi.Proxy{Name: "leaf-a", Type: "Shadowsocks", Now: ""}
	proxiesMap["leaf-b"] = coreapi.Proxy{Name: "leaf-b", Type: "Direct", Now: ""}

	proxiesBody, err := json.Marshal(coreapi.ProxiesResponse{Proxies: proxiesMap})
	if err != nil {
		t.Fatal(err)
	}

	atCapacity := make(chan struct{})
	release := make(chan struct{})
	var observed, unblock sync.Once
	defer unblock.Do(func() { close(release) })
	var inFlight, maxInFlight atomic.Int32
	var mu sync.Mutex
	probed := make(map[string]int, uniqueNodes)
	var badQuery atomic.Bool

	a, _ := newDelayCheckTestApp(t,
		func(w http.ResponseWriter, r *http.Request) {
			w.Write(proxiesBody)
		},
		func(w http.ResponseWriter, r *http.Request) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			if cur == delayCheckWorkers {
				observed.Do(func() { close(atCapacity) })
			}

			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
			if r.URL.Query().Get("url") != wantURL || r.URL.Query().Get("timeout") != strconv.Itoa(wantTimeout) {
				badQuery.Store(true)
			}

			mu.Lock()
			probed[name]++
			mu.Unlock()

			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			fmt.Fprint(w, `{"delay":50}`)
		},
	)

	if _, _, err := a.settings.Update(func(s *config.Settings) {
		s.Latency.URL = wantURL
		s.Latency.TimeoutMs = wantTimeout
	}); err != nil {
		t.Fatal(err)
	}

	// A barrier observes actual simultaneous requests without benchmarking the
	// CI runner's scheduler. The second wave cannot begin until we release it.
	done := make(chan struct{})
	go func() { defer close(done); a.checkCurrentDelays() }()
	select {
	case <-atCapacity:
	case <-time.After(5 * time.Second):
		t.Fatalf("expected %d simultaneous requests, saw %d", delayCheckWorkers, maxInFlight.Load())
	}
	unblock.Do(func() { close(release) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sweep did not finish after release")
	}
	if got := maxInFlight.Load(); got > delayCheckWorkers {
		t.Fatalf("max in-flight requests = %d, want <= %d", got, delayCheckWorkers)
	} else if got < 2 {
		t.Fatalf("max in-flight requests = %d, expected concurrent probing", got)
	}
	if badQuery.Load() {
		t.Fatal("probe request had unexpected url or timeout query parameters")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(probed) != uniqueNodes {
		t.Fatalf("probed %d unique proxies, want %d", len(probed), uniqueNodes)
	}
	for i := range uniqueNodes {
		name := fmt.Sprintf("node-%02d", i)
		if probed[name] != 1 {
			t.Errorf("proxy %q probed %d times, want 1", name, probed[name])
		}
	}
	if a.delayChecking.Load() {
		t.Fatal("single-flight guard remained set after checkCurrentDelays returned")
	}
}

func TestCheckCurrentDelaysSingleFlight(t *testing.T) {
	var countProxies atomic.Bool
	var proxiesCalls atomic.Int32
	inDelay := make(chan struct{}, 1)
	releaseDelay := make(chan struct{})
	var failProxies atomic.Bool

	a, _ := newDelayCheckTestApp(t,
		func(w http.ResponseWriter, r *http.Request) {
			if countProxies.Load() {
				proxiesCalls.Add(1)
			}
			if failProxies.Load() {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			fmt.Fprint(w, `{"proxies":{"G":{"type":"Selector","now":"node-01"}}}`)
		},
		func(w http.ResponseWriter, r *http.Request) {
			select {
			case inDelay <- struct{}{}:
			default:
			}
			select {
			case <-releaseDelay:
			case <-r.Context().Done():
				return
			}
			fmt.Fprint(w, `{"delay":10}`)
		},
	)

	countProxies.Store(true)

	done := make(chan struct{})
	go func() {
		defer close(done)
		a.checkCurrentDelays()
	}()

	select {
	case <-inDelay:
	case <-time.After(2 * time.Second):
		t.Fatal("first sweep did not reach /proxies/{name}/delay")
	}

	// Overlapping trigger must return immediately without fetching /proxies again.
	overlapDone := make(chan struct{})
	go func() { defer close(overlapDone); a.checkCurrentDelays() }()
	select {
	case <-overlapDone:
	case <-time.After(2 * time.Second):
		t.Fatal("overlapping sweep waited for the blocked first sweep")
	}
	if got := proxiesCalls.Load(); got != 1 {
		t.Fatalf("proxies fetch count during overlap = %d, want 1", got)
	}

	close(releaseDelay)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("first sweep did not complete after release")
	}
	if a.delayChecking.Load() {
		t.Fatal("single-flight guard remained set after completion")
	}

	// Early return on /proxies error must also release the guard.
	failProxies.Store(true)
	a.checkCurrentDelays()
	if got := proxiesCalls.Load(); got != 2 {
		t.Fatalf("proxies fetch count after error run = %d, want 2", got)
	}
	if a.delayChecking.Load() {
		t.Fatal("single-flight guard remained set after /proxies error")
	}

	// Early return when probe() is nil must also release the guard.
	a.core.Stop(t.Context())
	a.checkCurrentDelays()
	if a.delayChecking.Load() {
		t.Fatal("single-flight guard remained set when probe() was nil")
	}
}

func TestCheckCurrentDelaysCancellationResetsGuard(t *testing.T) {
	const uniqueNodes = 16
	proxiesMap := make(map[string]coreapi.Proxy, uniqueNodes)
	for i := range uniqueNodes {
		proxiesMap[fmt.Sprintf("group-%02d", i)] = coreapi.Proxy{
			Name: fmt.Sprintf("group-%02d", i),
			Type: "Selector",
			Now:  fmt.Sprintf("node-%02d", i),
		}
	}
	proxiesBody, err := json.Marshal(coreapi.ProxiesResponse{Proxies: proxiesMap})
	if err != nil {
		t.Fatal(err)
	}

	var blockDelay atomic.Bool
	blockDelay.Store(true)
	var entered atomic.Int32
	workersStarted := make(chan struct{}, 1)
	var completedAfterRestart atomic.Int32

	a, l := newDelayCheckTestApp(t,
		func(w http.ResponseWriter, r *http.Request) {
			w.Write(proxiesBody)
		},
		func(w http.ResponseWriter, r *http.Request) {
			if blockDelay.Load() {
				if entered.Add(1) == delayCheckWorkers {
					select {
					case workersStarted <- struct{}{}:
					default:
					}
				}
				<-r.Context().Done()
				return
			}
			completedAfterRestart.Add(1)
			fmt.Fprint(w, `{"delay":5}`)
		},
	)

	done := make(chan struct{})
	go func() {
		defer close(done)
		a.checkCurrentDelays()
	}()

	select {
	case <-workersStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected %d workers in flight, got %d", delayCheckWorkers, entered.Load())
	}

	// Stopping the core cancels p.ctx; all in-flight workers must exit promptly.
	a.core.Stop(t.Context())
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("checkCurrentDelays did not exit promptly after p.ctx cancellation")
	}
	if a.delayChecking.Load() {
		t.Fatal("single-flight guard remained set after cancellation")
	}

	// Restart core and verify a subsequent sweep runs cleanly.
	blockDelay.Store(false)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := a.core.Start(ctx, l); err != nil {
		t.Fatal(err)
	}
	a.checkCurrentDelays()
	if got := completedAfterRestart.Load(); got != uniqueNodes {
		t.Fatalf("subsequent sweep completed %d probes, want %d", got, uniqueNodes)
	}
	if a.delayChecking.Load() {
		t.Fatal("single-flight guard remained set after subsequent run")
	}
}
