package cloudsync

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	stdsync "sync"
	"sync/atomic"
	"testing"
	"time"

	xwebdav "golang.org/x/net/webdav"

	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

type instrumentedServer struct {
	*server
	delay       atomic.Int64 // nanoseconds, applied to object/backup requests outside lock
	inFlight    atomic.Int32
	maxInFlight atomic.Int32

	mu       stdsync.Mutex
	counts   map[string]int // "METHOD /kind" -> count
	hook     func(w http.ResponseWriter, r *http.Request) bool
	mkcolObj atomic.Int32
}

func newInstrumentedServer(t *testing.T, etags bool) *instrumentedServer {
	t.Helper()
	base := &server{fs: xwebdav.NewMemFS(), etags: etags}
	is := &instrumentedServer{
		server: base,
		counts: map[string]int{},
	}
	h := &xwebdav.Handler{Prefix: "/dav", FileSystem: base.fs, LockSystem: xwebdav.NewMemLS()}
	base.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "ada" || p != "pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		isObj := strings.Contains(r.URL.Path, "/objects/") && !strings.HasSuffix(r.URL.Path, "/objects/")
		isBackup := strings.Contains(r.URL.Path, "/backups/") && !strings.HasSuffix(r.URL.Path, "/backups/")

		if r.Method == "MKCOL" && strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/objects") {
			is.mkcolObj.Add(1)
		}

		if isObj || isBackup {
			cur := is.inFlight.Add(1)
			for {
				prev := is.maxInFlight.Load()
				if cur <= prev || is.maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer is.inFlight.Add(-1)

			if d := time.Duration(is.delay.Load()); d > 0 {
				select {
				case <-time.After(d):
				case <-r.Context().Done():
					return
				}
			}
		}

		is.mu.Lock()
		if isObj {
			is.counts[r.Method+" object"]++
		} else if isBackup {
			is.counts[r.Method+" backup"]++
		}
		hook := is.hook
		is.mu.Unlock()

		if hook != nil && hook(w, r) {
			return
		}

		base.mu.Lock()
		defer base.mu.Unlock()
		if r.Method == http.MethodPut {
			base.puts++
			if base.etags {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, r.URL.Path, nil))
				exists := rec.Code == http.StatusOK
				cur := rec.Header().Get("ETag")
				if (r.Header.Get("If-None-Match") == "*" && exists) ||
					(r.Header.Get("If-Match") != "" && r.Header.Get("If-Match") != cur) {
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
			}
		}
		if !base.etags {
			w = noETag{w}
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(base.Close)
	return is
}

func (is *instrumentedServer) resetStats() {
	is.mu.Lock()
	is.counts = map[string]int{}
	is.mu.Unlock()
	is.maxInFlight.Store(0)
	is.mkcolObj.Store(0)
}

func (is *instrumentedServer) count(key string) int {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.counts[key]
}

func (is *instrumentedServer) setHook(fn func(w http.ResponseWriter, r *http.Request) bool) {
	is.mu.Lock()
	is.hook = fn
	is.mu.Unlock()
}

func TestParallelTransferSpeedup(t *testing.T) {
	const (
		numObjects  = 20
		reqDelay    = 60 * time.Millisecond
		rotateDelay = 80 * time.Millisecond
		testPass    = "test-passphrase"
		newTestPass = "new-test-passphrase"
	)

	measurePush := func(t *testing.T, maxConc int) (time.Duration, int32) {
		t.Helper()
		s := newInstrumentedServer(t, true)
		a := newDevice(t, s.server, "a", testPass, "ask")
		a.eng.MaxConcurrency = maxConc
		for i := 0; i < numObjects; i++ {
			a.src.set(fmt.Sprintf("profile/p%02d", i), fmt.Sprintf("body-%02d", i))
		}
		s.resetStats()
		s.delay.Store(int64(reqDelay))
		start := time.Now()
		r := a.sync(t)
		dur := time.Since(start)
		s.delay.Store(0)
		if len(r.Pushed) != numObjects {
			t.Fatalf("pushed=%d want %d", len(r.Pushed), numObjects)
		}
		return dur, s.maxInFlight.Load()
	}

	measurePull := func(t *testing.T, maxConc int) (time.Duration, int32) {
		t.Helper()
		s := newInstrumentedServer(t, true)
		a := newDevice(t, s.server, "a", testPass, "ask")
		for i := 0; i < numObjects; i++ {
			a.src.set(fmt.Sprintf("profile/p%02d", i), fmt.Sprintf("body-%02d", i))
		}
		a.sync(t)

		b := newDevice(t, s.server, "b", testPass, "ask")
		b.eng.MaxConcurrency = maxConc
		s.resetStats()
		s.delay.Store(int64(reqDelay))
		start := time.Now()
		r := b.sync(t)
		dur := time.Since(start)
		s.delay.Store(0)
		if len(r.Pulled) != numObjects {
			t.Fatalf("pulled=%d want %d", len(r.Pulled), numObjects)
		}
		return dur, s.maxInFlight.Load()
	}

	measureMerge := func(t *testing.T, maxConc int) (time.Duration, int32) {
		t.Helper()
		s := newInstrumentedServer(t, true)
		a := newDevice(t, s.server, "a", testPass, "ask")
		b := newDevice(t, s.server, "b", testPass, "ask")
		a.eng.Mergeable = func(string) bool { return true }
		b.eng.Mergeable = func(string) bool { return true }
		b.src.merge = func(_ string, base, local, remote []byte, preferRemote bool) ([]byte, bool) {
			return MergeJSON(base, local, remote, preferRemote)
		}
		for i := 0; i < numObjects; i++ {
			p := fmt.Sprintf("settings/s%02d", i)
			a.src.set(p, fmt.Sprintf(`{"a":0,"b":0,"id":%d}`, i))
		}
		a.sync(t)
		b.sync(t)
		for i := 0; i < numObjects; i++ {
			p := fmt.Sprintf("settings/s%02d", i)
			a.src.set(p, fmt.Sprintf(`{"a":1,"b":0,"id":%d}`, i))
			b.src.set(p, fmt.Sprintf(`{"a":0,"b":2,"id":%d}`, i))
		}
		a.sync(t)

		b.eng.MaxConcurrency = maxConc
		s.resetStats()
		s.delay.Store(int64(reqDelay))
		start := time.Now()
		r := b.sync(t)
		dur := time.Since(start)
		s.delay.Store(0)
		if len(r.Merged) != numObjects {
			t.Fatalf("merged=%d want %d", len(r.Merged), numObjects)
		}
		return dur, s.maxInFlight.Load()
	}

	measureGC := func(t *testing.T, maxConc int) (time.Duration, int32) {
		t.Helper()
		s := newInstrumentedServer(t, true)
		now := time.Now().UTC()
		a := newDevice(t, s.server, "a", testPass, "ask")
		a.eng.Now = func() time.Time { return now }
		for i := 0; i < numObjects; i++ {
			a.src.set(fmt.Sprintf("profile/p%02d", i), fmt.Sprintf("v1-%02d", i))
		}
		a.sync(t)
		// Replace all objects so the old 20 become orphans.
		for i := 0; i < numObjects; i++ {
			a.src.set(fmt.Sprintf("profile/p%02d", i), fmt.Sprintf("v2-%02d", i))
		}
		a.sync(t)

		// Both clocks must show the objects as old: local skew alone must
		// never make a newly uploaded object eligible for deletion.
		now = now.Add(48 * time.Hour)
		s.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			w.Header().Set("Date", now.Format(http.TimeFormat))
			return false
		})
		a.eng.MaxConcurrency = maxConc
		m, err := a.eng.Manifest(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		s.resetStats()
		s.delay.Store(int64(reqDelay))
		start := time.Now()
		a.eng.maybeGC(context.Background(), m)
		dur := time.Since(start)
		s.delay.Store(0)
		if got := s.count("DELETE object"); got != numObjects {
			t.Fatalf("deleted=%d want %d", got, numObjects)
		}
		return dur, s.maxInFlight.Load()
	}

	measureRotate := func(t *testing.T, maxConc int) (time.Duration, int32) {
		t.Helper()
		s := newInstrumentedServer(t, true)
		a := withIdentity(newDevice(t, s.server, "a", testPass, "ask"))
		for i := 0; i < numObjects; i++ {
			a.src.set(fmt.Sprintf("profile/p%02d", i), fmt.Sprintf("body-%02d", i))
		}
		a.sync(t)
		ctx := context.Background()
		for i := 0; i < 16; i++ {
			snap := Snapshot{
				Created: time.Now().Add(time.Duration(i) * time.Second),
				Files:   map[string][]byte{"profile/p00": []byte(fmt.Sprintf("snap-%d", i))},
			}
			if _, err := a.eng.UploadBackup(ctx, snap, 30); err != nil {
				t.Fatal(err)
			}
		}

		a.eng.MaxConcurrency = maxConc
		s.resetStats()
		s.delay.Store(int64(rotateDelay))
		start := time.Now()
		if _, err := a.eng.Rotate(ctx, newTestPass, nil, nil); err != nil {
			t.Fatal(err)
		}
		dur := time.Since(start)
		s.delay.Store(0)
		return dur, s.maxInFlight.Load()
	}

	cases := []struct {
		name string
		fn   func(*testing.T, int) (time.Duration, int32)
	}{
		{"push", measurePush},
		{"pull", measurePull},
		{"merge", measureMerge},
		{"gc", measureGC},
		{"rotate", measureRotate},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serialDur, serialPeak := tc.fn(t, 1)
			parallelDur, parallelPeak := tc.fn(t, 0) // default 4
			speedup := float64(serialDur) / float64(parallelDur)
			t.Logf("%s: serial=%v (peak=%d) parallel=%v (peak=%d) speedup=%.2fx",
				tc.name, serialDur, serialPeak, parallelDur, parallelPeak, speedup)
			// Wall-clock speedup varies with CI contention; the observed peak
			// verifies the structural bound, rather than a scheduler-dependent ratio.
			if serialPeak != 1 {
				t.Fatalf("%s serial peak concurrency=%d want 1", tc.name, serialPeak)
			}
			if parallelPeak < 2 || parallelPeak > defaultMaxConcurrency {
				t.Fatalf("%s parallel peak concurrency=%d want in [2, %d]",
					tc.name, parallelPeak, defaultMaxConcurrency)
			}
		})
	}
}

func TestDuplicateHashesTransferOnce(t *testing.T) {
	for _, etags := range []bool{true, false} {
		t.Run(fmt.Sprint("etags=", etags), func(t *testing.T) {
			s := newInstrumentedServer(t, etags)
			a := withIdentity(newDevice(t, s.server, "a", "test-passphrase", "ask"))
			b := withIdentity(newDevice(t, s.server, "b", "test-passphrase", "ask"))
			a.eng.Mergeable = func(string) bool { return true }
			b.eng.Mergeable = func(string) bool { return true }
			b.src.merge = func(_ string, base, local, remote []byte, preferRemote bool) ([]byte, bool) {
				return MergeJSON(base, local, remote, preferRemote)
			}

			// 8 paths sharing only 2 unique payloads.
			for i := 0; i < 8; i++ {
				body := `{"a":0,"b":0,"group":0}`
				if i%2 == 1 {
					body = `{"a":0,"b":0,"group":1}`
				}
				a.src.set(fmt.Sprintf("item/%02d", i), body)
			}

			// 1. buildManifest: 8 pushed paths, only 2 unique object PUTs.
			s.resetStats()
			if r := a.sync(t); len(r.Pushed) != 8 {
				t.Fatalf("pushed=%d want 8", len(r.Pushed))
			}
			if got := s.count("PUT object"); got != 2 {
				t.Fatalf("buildManifest PUT object=%d want 2", got)
			}

			// 2. applyLocal: 8 pulled paths, only 2 unique object GETs.
			s.resetStats()
			if r := b.sync(t); len(r.Pulled) != 8 {
				t.Fatalf("pulled=%d want 8", len(r.Pulled))
			}
			if got := s.count("GET object"); got != 2 {
				t.Fatalf("applyLocal GET object=%d want 2", got)
			}

			// 3. plan (actMerge): 8 merge paths sharing 2 unique remote payloads.
			for i := 0; i < 8; i++ {
				g := i % 2
				a.src.set(fmt.Sprintf("item/%02d", i), fmt.Sprintf(`{"a":1,"b":0,"group":%d}`, g))
				b.src.set(fmt.Sprintf("item/%02d", i), fmt.Sprintf(`{"a":0,"b":2,"group":%d}`, g))
			}
			a.sync(t)
			s.resetStats()
			if r := b.sync(t); len(r.Merged) != 8 {
				t.Fatalf("merged=%d want 8", len(r.Merged))
			}
			if got := s.count("GET object"); got != 2 {
				t.Fatalf("plan GET object=%d want 2", got)
			}
			if got := s.count("PUT object"); got != 2 {
				t.Fatalf("merged buildManifest PUT object=%d want 2", got)
			}

			// 4. Rotate: 8 live paths sharing 2 unique objects -> 2 GET + 2 PUT.
			s.resetStats()
			if _, err := b.eng.Rotate(context.Background(), "new-test-passphrase", nil, nil); err != nil {
				t.Fatal(err)
			}
			if got := s.count("GET object"); got != 2 {
				t.Fatalf("Rotate GET object=%d want 2", got)
			}
			if got := s.count("PUT object"); got != 2 {
				t.Fatalf("Rotate PUT object=%d want 2", got)
			}
		})
	}
}

func TestBuildManifestDirRecoveryNoStorm(t *testing.T) {
	s := newInstrumentedServer(t, true)
	a := newDevice(t, s.server, "a", "test-passphrase", "ask")
	a.src.set("profile/init", "init")
	a.sync(t)

	// Remove objects/ directory on server to force on-demand recovery.
	if err := s.fs.RemoveAll(context.Background(), "/MyGO-Clash/objects"); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 12; i++ {
		a.src.set(fmt.Sprintf("profile/p%02d", i), fmt.Sprintf("data-%02d", i))
	}
	s.resetStats()
	s.delay.Store(int64(15 * time.Millisecond))
	r := a.sync(t)
	s.delay.Store(0)
	if len(r.Pushed) != 12 {
		t.Fatalf("pushed=%d want 12", len(r.Pushed))
	}
	if mkcols := s.mkcolObj.Load(); mkcols != 1 {
		t.Fatalf("objects MKCOL count=%d want 1 (no MkdirAll storm)", mkcols)
	}
}

func TestRateLimitAbortsQueuedTransfers(t *testing.T) {
	const total = 20

	t.Run("buildManifest", func(t *testing.T) {
		s := newInstrumentedServer(t, true)
		a := newDevice(t, s.server, "a", "test-passphrase", "ask")
		a.src.set("init", "v0")
		a.sync(t)

		for i := 0; i < total; i++ {
			a.src.set(fmt.Sprintf("profile/p%02d", i), fmt.Sprintf("body-%02d", i))
		}
		var objPuts atomic.Int32
		s.resetStats()
		s.delay.Store(int64(20 * time.Millisecond))
		s.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/objects/") {
				if objPuts.Add(1) >= 2 {
					w.Header().Set("Retry-After", "60")
					w.WriteHeader(http.StatusTooManyRequests)
					return true
				}
			}
			return false
		})
		_, err := a.eng.Sync(context.Background())
		s.delay.Store(0)
		var limitErr *webdav.LimitError
		if !errors.As(err, &limitErr) {
			t.Fatalf("err=%v want *webdav.LimitError", err)
		}
		if puts := s.count("PUT object"); puts > defaultMaxConcurrency+2 {
			t.Fatalf("PUT object=%d expected abort well below %d", puts, total)
		}
	})

	t.Run("maybeGC", func(t *testing.T) {
		s := newInstrumentedServer(t, true)
		now := time.Now().UTC()
		a := newDevice(t, s.server, "a", "test-passphrase", "ask")
		a.eng.Now = func() time.Time { return now }
		for i := 0; i < total; i++ {
			a.src.set(fmt.Sprintf("profile/p%02d", i), fmt.Sprintf("v1-%02d", i))
		}
		a.sync(t)
		for i := 0; i < total; i++ {
			a.src.set(fmt.Sprintf("profile/p%02d", i), fmt.Sprintf("v2-%02d", i))
		}
		a.sync(t)
		m, err := a.eng.Manifest(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(48 * time.Hour)

		var dels atomic.Int32
		s.resetStats()
		s.delay.Store(int64(20 * time.Millisecond))
		s.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			w.Header().Set("Date", now.Format(http.TimeFormat))
			if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/objects/") {
				if dels.Add(1) >= 2 {
					w.Header().Set("Retry-After", "60")
					w.WriteHeader(http.StatusTooManyRequests)
					return true
				}
			}
			return false
		})
		a.eng.maybeGC(context.Background(), m)
		s.delay.Store(0)
		if got := s.count("DELETE object"); got < 2 || got > defaultMaxConcurrency+2 {
			t.Fatalf("DELETE object=%d expected abort well below %d", got, total)
		}
	})

	t.Run("RotateLiveObjects", func(t *testing.T) {
		s := newInstrumentedServer(t, true)
		a := withIdentity(newDevice(t, s.server, "a", "test-passphrase", "ask"))
		for i := 0; i < total; i++ {
			a.src.set(fmt.Sprintf("profile/p%02d", i), fmt.Sprintf("body-%02d", i))
		}
		a.sync(t)

		var gets atomic.Int32
		s.resetStats()
		s.delay.Store(int64(20 * time.Millisecond))
		s.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/objects/") {
				if gets.Add(1) >= 2 {
					w.Header().Set("Retry-After", "60")
					w.WriteHeader(http.StatusTooManyRequests)
					return true
				}
			}
			return false
		})
		_, err := a.eng.Rotate(context.Background(), "new-test-passphrase", nil, nil)
		s.delay.Store(0)
		var limitErr *webdav.LimitError
		if !errors.As(err, &limitErr) {
			t.Fatalf("err=%v want *webdav.LimitError", err)
		}
		if got := s.count("GET object"); got > defaultMaxConcurrency+2 {
			t.Fatalf("Rotate GET object=%d expected abort well below %d", got, total)
		}
	})

	t.Run("RotateBackups", func(t *testing.T) {
		s := newInstrumentedServer(t, true)
		a := withIdentity(newDevice(t, s.server, "a", "test-passphrase", "ask"))
		a.src.set("profile/p00", "body-00")
		a.sync(t)
		ctx := context.Background()
		for i := 0; i < total; i++ {
			snap := Snapshot{
				Created: time.Now().Add(time.Duration(i) * time.Second),
				Files:   map[string][]byte{"profile/p00": []byte(fmt.Sprintf("snap-%d", i))},
			}
			if _, err := a.eng.UploadBackup(ctx, snap, total+5); err != nil {
				t.Fatal(err)
			}
		}

		s.resetStats()
		s.delay.Store(int64(20 * time.Millisecond))
		s.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/backups/") {
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				return true
			}
			return false
		})
		keys2, err := a.eng.Rotate(ctx, "new-test-passphrase", nil, nil)
		s.delay.Store(0)
		if keys2 == nil {
			t.Fatal("expected new keys to be returned even when backups hit rate limit")
		}
		var limitErr *webdav.LimitError
		if !errors.As(err, &limitErr) {
			t.Fatalf("err=%v want wrapped *webdav.LimitError", err)
		}
		if !strings.Contains(err.Error(), fmt.Sprintf("%d backups could not be encrypted again", total)) {
			t.Fatalf("stopped rotation must count unstarted backups: %v", err)
		}
		if got := s.count("GET backup"); got > defaultMaxConcurrency+2 {
			t.Fatalf("Rotate GET backup=%d expected abort well below %d", got, total)
		}
	})
}

func TestPlanConflictOrderPreserved(t *testing.T) {
	for _, etags := range []bool{true, false} {
		t.Run(fmt.Sprint("etags=", etags), func(t *testing.T) {
			s := newInstrumentedServer(t, etags)
			a := newDevice(t, s.server, "a", "test-passphrase", "ask")
			b := newDevice(t, s.server, "b", "test-passphrase", "ask")
			b.eng.Mergeable = func(p string) bool { return p == "a-merge" || p == "c-merge" }
			b.src.merge = func(string, []byte, []byte, []byte, bool) ([]byte, bool) { return nil, false }

			for _, p := range []string{"a-merge", "b-plain", "c-merge", "d-plain"} {
				a.src.set(p, "base-"+p)
			}
			a.sync(t)
			b.sync(t)
			for _, p := range []string{"a-merge", "b-plain", "c-merge", "d-plain"} {
				a.src.set(p, "remote-"+p)
				b.src.set(p, "local-"+p)
			}
			a.sync(t)

			r := b.sync(t)
			want := []string{"a-merge", "b-plain", "c-merge", "d-plain"}
			if len(r.Conflicts) != len(want) {
				t.Fatalf("conflicts=%d want %d", len(r.Conflicts), len(want))
			}
			for i, w := range want {
				if r.Conflicts[i].Path != w {
					t.Fatalf("conflict[%d]=%q want %q", i, r.Conflicts[i].Path, w)
				}
			}
		})
	}
}

func TestRotateBackupPartialFailure(t *testing.T) {
	s := newInstrumentedServer(t, true)
	a := withIdentity(newDevice(t, s.server, "a", "test-passphrase", "ask"))
	a.src.set("profile/x", "x1")
	a.sync(t)
	ctx := context.Background()
	for i := 0; i < 6; i++ {
		snap := Snapshot{
			Created: time.Now().Add(time.Duration(i) * time.Second),
			Files:   map[string][]byte{"profile/x": []byte(fmt.Sprintf("snap-%d", i))},
		}
		if _, err := a.eng.UploadBackup(ctx, snap, 10); err != nil {
			t.Fatal(err)
		}
	}
	list, err := a.eng.ListBackups(ctx)
	if err != nil || len(list) != 6 {
		t.Fatalf("list=%d err=%v", len(list), err)
	}
	failName := list[2].Name
	s.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/backups/"+failName) {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		return false
	})

	keys2, err := a.eng.Rotate(ctx, "new-test-passphrase", nil, nil)
	if keys2 == nil || err == nil || !strings.Contains(err.Error(), "1 backups could not be encrypted again") {
		t.Fatalf("keys2=%v err=%v", keys2, err)
	}
	s.setHook(nil)
	// The other 5 backups must be readable with the new key.
	for _, b := range list {
		if b.Name == failName {
			continue
		}
		if _, err := a.eng.DownloadBackup(ctx, b.Name); err != nil {
			t.Fatalf("backup %s not re-encrypted: %v", b.Name, err)
		}
	}
}

func TestFailedDirectoryRecoverySharedByBatch(t *testing.T) {
	var d dirRecovery
	var calls atomic.Int32
	blocked := errors.New("directory unavailable")
	if err := runParallel(context.Background(), 4, 12, func(ctx context.Context, _ int) error {
		err := d.ensure(ctx, func(context.Context) error { calls.Add(1); return blocked })
		if !errors.Is(err, blocked) {
			return fmt.Errorf("unexpected recovery result: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("MkdirAll attempted %d times, want 1", n)
	}
}

func TestPrefetchFailurePreservesConflictChoice(t *testing.T) {
	s := newInstrumentedServer(t, true)
	a := newDevice(t, s.server, "a", "test-passphrase", "ask")
	b := newDevice(t, s.server, "b", "test-passphrase", "ask")
	for _, d := range []*device{a, b} {
		d.eng.Mergeable = func(p string) bool { return p == "a-merge" }
	}
	b.src.merge = func(_ string, _, _, remote []byte, _ bool) ([]byte, bool) { return remote, true }
	for _, p := range []string{"a-merge", "z-choice"} {
		a.src.set(p, "base")
	}
	a.sync(t)
	b.sync(t)
	for _, p := range []string{"a-merge", "z-choice"} {
		a.src.set(p, "remote")
		b.src.set(p, "local")
	}
	a.sync(t)
	if err := b.eng.State.Resolve("z-choice", KeepRemote); err != nil {
		t.Fatal(err)
	}
	s.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/objects/") {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		return false
	})
	if _, err := b.eng.Sync(context.Background()); err == nil {
		t.Fatal("expected remote prefetch failure")
	}
	if choice := b.eng.State.Resolutions["z-choice"]; choice != KeepRemote {
		t.Fatalf("failed attempt lost decision: %q", choice)
	}
	s.setHook(nil)
	b.sync(t)
	if got := b.src.get("z-choice"); got != "remote" {
		t.Fatalf("retry did not apply choice: %q", got)
	}
	if _, ok := b.eng.State.Resolutions["z-choice"]; ok {
		t.Fatal("successful attempt did not consume decision")
	}
}
