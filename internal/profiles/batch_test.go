package profiles

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

func TestUpdateBatchBoundedConcurrency(t *testing.T) {
	const numProfiles = 8
	started := make(chan struct{}, numProfiles)
	release := make(chan struct{})

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		started <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		fmt.Fprint(w, sub)
	}))
	defer srv.Close()

	m := newManager(t)
	uids := make([]string, numProfiles)
	for i := range numProfiles {
		uid := fmt.Sprintf("remote-%d", i)
		uids[i] = uid
		p := Profile{UID: uid, Type: TypeRemote, URL: fmt.Sprintf("%s/%d", srv.URL, i), Updated: 1}
		if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
			t.Fatal(err)
		}
	}

	reported := map[string]error{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.UpdateBatch(ctx, uids, 0, 0, func(uid string, err error) {
			reported[uid] = err
		})
	}()
	defer func() { cancel(); <-done }()
	for range DefaultUpdateConcurrency {
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			t.Fatal("workers did not fill available slots")
		}
	}
	close(release)
	<-done

	if len(reported) != numProfiles {
		t.Fatalf("reported %d profiles, want %d", len(reported), numProfiles)
	}
	for _, uid := range uids {
		if err := reported[uid]; err != nil {
			t.Fatalf("profile %s failed: %v", uid, err)
		}
	}

	peak := maxInFlight.Load()
	if peak != DefaultUpdateConcurrency {
		t.Fatalf("peak concurrency = %d, want %d", peak, DefaultUpdateConcurrency)
	}
}

func TestUpdateBatchStalledEndpointDoesNotBlockOthers(t *testing.T) {
	stalledStarted := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stalled" {
			close(stalledStarted)
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, sub+"# updated\n")
	}))
	defer srv.Close()

	m := newManager(t)
	uids := []string{"stalled", "ok-1", "ok-2", "ok-3", "ok-4"}
	for _, uid := range uids {
		path := "/ok/" + uid
		if uid == "stalled" {
			path = "/stalled"
		}
		p := Profile{UID: uid, Type: TypeRemote, URL: srv.URL + path, Updated: 1}
		if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	healthyDone := make(chan string, 4)
	var mu sync.Mutex
	results := map[string]error{}

	batchDone := make(chan struct{})
	go func() {
		defer close(batchDone)
		m.UpdateBatch(ctx, uids, 0, 0, func(uid string, err error) {
			mu.Lock()
			results[uid] = err
			mu.Unlock()
			if uid != "stalled" && err == nil {
				healthyDone <- uid
			}
		})
	}()

	select {
	case <-stalledStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled request did not start in time")
	}

	// All 4 healthy profiles must complete while the stalled request is still hanging.
	for range 4 {
		select {
		case <-healthyDone:
		case <-time.After(2 * time.Second):
			t.Fatal("healthy profile was blocked by stalled endpoint")
		}
	}

	cancel()
	select {
	case <-batchDone:
	case <-time.After(2 * time.Second):
		t.Fatal("UpdateBatch did not exit after context cancellation")
	}

	mu.Lock()
	defer mu.Unlock()
	if results["stalled"] == nil {
		t.Fatal("expected error for canceled stalled profile")
	}
	for _, uid := range uids[1:] {
		if results[uid] != nil {
			t.Fatalf("healthy profile %s failed: %v", uid, results[uid])
		}
	}
}

func TestRunSchedulerStalledEndpointDoesNotBlockOthers(t *testing.T) {
	stalledStarted := make(chan struct{})
	var stalledOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stalled" {
			stalledOnce.Do(func() { close(stalledStarted) })
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, sub+"# scheduled\n")
	}))
	defer srv.Close()

	m := newManager(t)
	uids := []string{"stalled", "due-1", "due-2", "due-3", "due-4"}
	for _, uid := range uids {
		path := "/ok/" + uid
		if uid == "stalled" {
			path = "/stalled"
		}
		p := Profile{
			UID:     uid,
			Type:    TypeRemote,
			URL:     srv.URL + path,
			Updated: 1,
			Option:  Option{UpdateInterval: 60},
		}
		if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	healthyDone := make(chan string, 4)
	schedDone := make(chan struct{})
	go func() {
		defer close(schedDone)
		m.RunScheduler(ctx, func(uid string, err error) {
			if uid != "stalled" && err == nil {
				healthyDone <- uid
			}
		})
	}()

	select {
	case <-stalledStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled scheduled request did not start")
	}

	for range 4 {
		select {
		case <-healthyDone:
		case <-time.After(2 * time.Second):
			t.Fatal("scheduled healthy profile was blocked by stalled endpoint")
		}
	}

	cancel()
	select {
	case <-schedDone:
	case <-time.After(2 * time.Second):
		t.Fatal("RunScheduler did not exit after context cancellation")
	}
}

func TestUpdateBatchContextCancellationStopsNewDownloads(t *testing.T) {
	const limit = 2
	started := make(chan struct{}, 8)
	var totalStarted atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalStarted.Add(1)
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()

	m := newManager(t)
	uids := make([]string, 8)
	for i := range uids {
		uid := fmt.Sprintf("cancel-%d", i)
		uids[i] = uid
		p := Profile{UID: uid, Type: TypeRemote, URL: fmt.Sprintf("%s/%d", srv.URL, i), Updated: 1}
		if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.UpdateBatch(ctx, uids, limit, 0, nil)
	}()

	for range limit {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("initial downloads did not start")
		}
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("UpdateBatch did not return after cancel")
	}

	if got := totalStarted.Load(); got != limit {
		t.Fatalf("started %d downloads after cancel, want %d (queued downloads should not start)", got, limit)
	}
}

func BenchmarkUpdateBatch(b *testing.B) {
	const (
		numProfiles = 8
		reqLatency  = 150 * time.Millisecond
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(reqLatency):
		case <-r.Context().Done():
			return
		}
		fmt.Fprint(w, sub)
	}))
	defer srv.Close()

	newBenchManager := func(b *testing.B) (*Manager, []string) {
		b.Helper()
		s, err := secure.NewSealer(secure.RandomBytes(32), nil)
		if err != nil {
			b.Fatal(err)
		}
		m, err := Open(b.TempDir(), s)
		if err != nil {
			b.Fatal(err)
		}
		uids := make([]string, numProfiles)
		for i := range numProfiles {
			uid := fmt.Sprintf("bench-%d", i)
			uids[i] = uid
			p := Profile{UID: uid, Type: TypeRemote, URL: fmt.Sprintf("%s/%d", srv.URL, i), Updated: 1}
			if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
				b.Fatal(err)
			}
		}
		return m, uids
	}

	for _, tc := range []struct {
		name  string
		limit int
	}{
		{name: "Sequential_1Worker", limit: 1},
		{name: "Concurrent_4Workers", limit: DefaultUpdateConcurrency},
	} {
		b.Run(tc.name, func(b *testing.B) {
			m, uids := newBenchManager(b)
			b.ResetTimer()
			for range b.N {
				m.UpdateBatch(b.Context(), uids, tc.limit, 0, nil)
			}
		})
	}
}
