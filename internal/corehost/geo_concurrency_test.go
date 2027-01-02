package corehost

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	stdhttptest "net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/chi"
	mhttp "github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	lc "github.com/metacubex/mihomo/listener/config"
	R "github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/rules/wrapper"
	"github.com/metacubex/mihomo/tunnel"
	D "github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func validGeoSiteBytes(t testing.TB) []byte {
	t.Helper()
	var domains []*router.Domain
	for _, v := range []string{"example.cn", "test.example.cn", "mihomo.example.cn", "mygo.example.cn"} {
		domains = append(domains, &router.Domain{Type: router.Domain_Full, Value: v})
	}
	b, err := proto.Marshal(&router.GeoSiteList{
		Entry: []*router.GeoSite{{CountryCode: "cn", Domain: domains}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 64 {
		t.Fatalf("expected geosite payload >= 64 bytes, got %d", len(b))
	}
	return b
}

func withGeoTLSServer(t testing.TB, handler http.Handler) *stdhttptest.Server {
	t.Helper()
	srv := stdhttptest.NewTLSServer(handler)
	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	prevTransport := geoTransport
	prevHome := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	geoTransport = func() *http.Transport {
		tr := defaultGeoTransport()
		tr.TLSClientConfig = tlsCfg
		return tr
	}
	t.Cleanup(func() {
		geoTransport = prevTransport
		C.SetHomeDir(prevHome)
		srv.Close()
	})
	return srv
}

func TestControlPlaneResponsiveDuringSlowGeoUpdate(t *testing.T) {
	payload := validGeoSiteBytes(t)
	started := make(chan struct{}, 1)
	srv := withGeoTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case <-r.Context().Done():
		}
	}))

	prevRules := tunnel.Rules()
	defer tunnel.UpdateRules(prevRules, nil, nil)
	prevMode := tunnel.Mode()
	defer tunnel.SetMode(prevMode)

	rule, err := R.ParseRule("DOMAIN", "geo-stall.example", "DIRECT", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tunnel.UpdateRules([]C.Rule{wrapper.NewRuleWrapper(rule)}, nil, nil)

	life, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	now := time.Now()
	receipt := &coreapi.ApplyResponse{
		ID:              "apply-1",
		MixedPort:       7897,
		MixedRepairPort: 7897,
		MixedChecked:    true,
	}
	h := &host{
		boot:      coreapi.Bootstrap{Mode: "sidecar", Home: C.Path.HomeDir()},
		life:      life,
		shutdown:  shutdown,
		hash:      "hash-geo-test",
		appliedAt: now,
		receipt:   receipt,
	}
	h.geo.commit(geoPlan{
		need:     map[string]bool{"geosite": true},
		sources:  map[string]string{"geosite": srv.URL + "/geosite.dat"},
		interval: time.Hour,
	})

	// Set up a live DNS listener so checkListeners exercises its applyMu paths.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := ln.Addr().String()
	_ = ln.Close()
	d, err := h.dns.prepare(t.Context(), &config.DNS{Enable: true, Listen: dnsAddr})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { h.dns.closeExcept(dnsListeners{}) }()
	if err := h.publishDNS(d, dnsReply(D.RcodeNameError)); err != nil {
		t.Fatal(err)
	}

	// Register routes so PathGeoFiles is exercised via the actual router handler.
	rtr := chi.NewRouter()
	h.routes(rtr)

	// Start a slow geoUpdate in the background that stalls for 2 seconds.
	updateDone := make(chan int, 1)
	updateCtx, cancelUpdate := context.WithCancel(t.Context())
	defer cancelUpdate()
	go func() {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", coreapi.PathGeoUpdate, nil).WithContext(updateCtx)
		h.geoUpdate(w, req)
		updateDone <- w.Code
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("geoUpdate did not reach test server")
	}

	const maxLatency = 50 * time.Millisecond

	// 1. general
	start := time.Now()
	w := httptest.NewRecorder()
	h.general(w, httptest.NewRequest("PATCH", coreapi.PathGeneral, strings.NewReader(`{"mode":"global"}`)))
	if elapsed := time.Since(start); w.Code != http.StatusNoContent || elapsed >= maxLatency {
		t.Fatalf("general during slow geoUpdate: status=%d elapsed=%v body=%s", w.Code, elapsed, w.Body)
	}

	// 2. rulesDisable
	ruleBody, err := json.Marshal(coreapi.RuleChange{
		Revision: coreapi.RuleRevision{ConfigHash: h.hash, AppliedAt: h.appliedAt},
		Disabled: map[int]bool{0: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	w = httptest.NewRecorder()
	h.rulesDisable(w, httptest.NewRequest("POST", coreapi.PathRulesDisable, bytes.NewReader(ruleBody)))
	if elapsed := time.Since(start); w.Code != http.StatusNoContent || elapsed >= maxLatency {
		t.Fatalf("rulesDisable during slow geoUpdate: status=%d elapsed=%v body=%s", w.Code, elapsed, w.Body)
	}

	// 3. repairLive
	live := liveListeners{
		mixed:    func() int { return 7897 },
		probe:    func(context.Context, int) error { return nil },
		setMixed: func(int) {},
		tun:      func() lc.Tun { return lc.Tun{} },
		trust:    func(context.Context, string) {},
	}
	start = time.Now()
	w = httptest.NewRecorder()
	h.repairLive(w, httptest.NewRequest("POST", coreapi.PathRepairMixed, strings.NewReader(`"apply-1"`)), live)
	if elapsed := time.Since(start); w.Code != http.StatusNoContent || elapsed >= maxLatency {
		t.Fatalf("repairLive during slow geoUpdate: status=%d elapsed=%v body=%s", w.Code, elapsed, w.Body)
	}

	// 4. PathGeoFiles (through privateControl with unix local addr)
	start = time.Now()
	w = httptest.NewRecorder()
	geoFilesReq := httptest.NewRequest("GET", coreapi.PathGeoFiles, nil)
	geoFilesReq = geoFilesReq.WithContext(context.WithValue(geoFilesReq.Context(), mhttp.LocalAddrContextKey, &net.UnixAddr{Name: "test.sock", Net: "unix"}))
	rtr.ServeHTTP(w, geoFilesReq)
	if elapsed := time.Since(start); w.Code != http.StatusOK || elapsed >= maxLatency {
		t.Fatalf("PathGeoFiles during slow geoUpdate: status=%d elapsed=%v body=%s", w.Code, elapsed, w.Body)
	}

	// 5. checkListeners (verify it actually repairs a stopped DNS socket without skipping)
	h.dns.udp.stopped.Store(true)
	oldUDP := h.dns.udp
	var watch socketWatch
	start = time.Now()
	if err := h.checkListeners(t.Context(), &watch, time.Now()); err != nil {
		t.Fatalf("checkListeners during slow geoUpdate: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= maxLatency {
		t.Fatalf("checkListeners took %v (want < %v)", elapsed, maxLatency)
	}
	if h.dns.udp == oldUDP {
		t.Fatal("checkListeners skipped DNS repair while geoUpdate was in flight")
	}

	cancelUpdate()
	select {
	case <-updateDone:
	case <-time.After(2 * time.Second):
		t.Fatal("canceled geoUpdate did not exit")
	}
}

func TestConcurrentGeoUpdateConflictsWithoutLockingApplyMu(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := withGeoTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(validGeoSiteBytes(t))
		case <-r.Context().Done():
		}
	}))

	life, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	h := &host{life: life, shutdown: shutdown}
	h.geo.commit(geoPlan{
		need:     map[string]bool{"geosite": true},
		sources:  map[string]string{"geosite": srv.URL + "/geosite.dat"},
		interval: time.Hour,
	})

	firstDone := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		h.geoUpdate(w, httptest.NewRequest("POST", coreapi.PathGeoUpdate, nil))
		firstDone <- w.Code
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first geoUpdate did not reach server")
	}

	// applyMu must remain free while geoUpdate is running.
	if !h.applyMu.TryLock() {
		t.Fatal("applyMu was held during geoUpdate")
	}
	h.applyMu.Unlock()

	// Second concurrent geoUpdate must return HTTP 409 Conflict immediately.
	w2 := httptest.NewRecorder()
	h.geoUpdate(w2, httptest.NewRequest("POST", coreapi.PathGeoUpdate, nil))
	if w2.Code != http.StatusConflict {
		t.Fatalf("second geoUpdate status = %d, want 409: %s", w2.Code, w2.Body)
	}

	close(release)
	select {
	case code := <-firstDone:
		if code != http.StatusNoContent {
			t.Fatalf("first geoUpdate status = %d, want 204", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first geoUpdate did not complete")
	}
}

func TestShutdownDrainImmediateDuringSlowGeoDownload(t *testing.T) {
	started := make(chan struct{}, 1)
	srv := withGeoTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(validGeoSiteBytes(t))
		case <-r.Context().Done():
		}
	}))

	life, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	h := &host{life: life, shutdown: shutdown}
	h.geo.mu.Lock()
	h.geo.plan = geoPlan{
		need:     map[string]bool{"geosite": true},
		sources:  map[string]string{"geosite": srv.URL + "/geosite.dat"},
		interval: time.Hour,
	}
	h.geo.mu.Unlock()

	updateDone := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		h.geoUpdate(w, httptest.NewRequest("POST", coreapi.PathGeoUpdate, nil))
		updateDone <- w.Code
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("geoUpdate did not start")
	}

	// Simulate stop signal + cleanup while slow geo download is in flight.
	shutdown()
	drained := make(chan struct{})
	start := time.Now()
	h.cleanup(func() {}, func() { close(drained) })
	elapsed := time.Since(start)
	select {
	case <-drained:
	default:
		t.Fatal("drain did not run")
	}
	if elapsed >= 200*time.Millisecond {
		t.Fatalf("cleanup waited %v during slow geo download", elapsed)
	}

	select {
	case <-updateDone:
	case <-time.After(2 * time.Second):
		t.Fatal("geoUpdate did not abort on shutdown")
	}

	h.geo.mu.Lock()
	next := h.geo.next
	h.geo.mu.Unlock()
	if !next.IsZero() {
		t.Fatalf("canceled geo update modified next: %v", next)
	}
}

func TestPrepareAndUpdateDeduplicatePerDatabaseDownload(t *testing.T) {
	payload := validGeoSiteBytes(t)
	var hits atomic.Int32
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	srv := withGeoTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))

	url := srv.URL + "/geosite.dat"
	var store geoStore
	store.commit(geoPlan{
		need:     map[string]bool{"geosite": true},
		sources:  map[string]string{"geosite": url},
		interval: time.Hour,
	})
	rawCfg := "geox-url:\n  geosite: " + url + "\nrules:\n  - GEOSITE,cn,DIRECT\n"

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		errs <- store.update(t.Context())
	}()
	// Wait until update has entered the HTTP handler before starting prepare.
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("update did not hit server")
	}
	go func() {
		defer wg.Done()
		_, err := store.prepare(t.Context(), "sidecar", rawCfg)
		errs <- err
	}()

	// Give prepare time to join the in-flight download.
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent prepare/update failed: %v", err)
		}
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("HTTP downloads = %d, want 1", got)
	}
	if _, err := os.Stat(C.Path.GeoSite()); err != nil {
		t.Fatalf("GeoSite.dat not written: %v", err)
	}
}

func TestApplyPrepareOutsideApplyMuReportsGeoStage(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := withGeoTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			w.WriteHeader(http.StatusInternalServerError)
		case <-r.Context().Done():
		}
	}))

	life, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	h := &host{
		boot:     coreapi.Bootstrap{Mode: "sidecar", Home: C.Path.HomeDir()},
		life:     life,
		shutdown: shutdown,
		hash:     "prev-hash",
	}
	rawCfg := "geox-url:\n  geosite: " + srv.URL + "/geosite.dat\nrules:\n  - GEOSITE,cn,DIRECT\n"
	body, err := json.Marshal(coreapi.ApplyRequest{ID: "apply-geo", Config: rawCfg})
	if err != nil {
		t.Fatal(err)
	}

	applyDone := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		h.apply(w, httptest.NewRequest("POST", coreapi.PathApply, bytes.NewReader(body)))
		applyDone <- w.Code
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("apply did not start geo.prepare download")
	}

	// applyMu must NOT be held while apply is inside geo.prepare.
	if !h.applyMu.TryLock() {
		t.Fatal("applyMu was held during apply's geo.prepare")
	}
	h.applyMu.Unlock()

	// health must report Stage: "geo" while geo.prepare is running.
	w := httptest.NewRecorder()
	h.health(w, httptest.NewRequest("GET", coreapi.PathHealth, nil))
	var got coreapi.Health
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || got.Stage != "geo" {
		t.Fatalf("health during apply geo.prepare: code=%d stage=%q", w.Code, got.Stage)
	}

	close(release)
	select {
	case code := <-applyDone:
		if code != http.StatusFailedDependency {
			t.Fatalf("failed geo.prepare status = %d, want 424", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("apply did not finish")
	}

	// Stage must clear after geo.prepare fails.
	w = httptest.NewRecorder()
	h.health(w, httptest.NewRequest("GET", coreapi.PathHealth, nil))
	got = coreapi.Health{}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Stage != "" {
		t.Fatalf("health stage after failed geo.prepare = %q, want empty", got.Stage)
	}
}

func BenchmarkControlPlaneDuringGeoUpdate(b *testing.B) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := withGeoTLSServer(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))

	prevRules := tunnel.Rules()
	defer tunnel.UpdateRules(prevRules, nil, nil)
	prevMode := tunnel.Mode()
	defer tunnel.SetMode(prevMode)

	rule, err := R.ParseRule("DOMAIN", "bench.example", "DIRECT", nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	tunnel.UpdateRules([]C.Rule{wrapper.NewRuleWrapper(rule)}, nil, nil)

	life, shutdown := context.WithCancel(b.Context())
	defer shutdown()
	h := &host{
		life:      life,
		shutdown:  shutdown,
		hash:      "bench-hash",
		appliedAt: time.Now(),
	}
	h.geo.commit(geoPlan{
		need:     map[string]bool{"geosite": true},
		sources:  map[string]string{"geosite": srv.URL + "/geosite.dat"},
		interval: time.Hour,
	})

	updateDone := make(chan struct{})
	go func() {
		defer close(updateDone)
		w := httptest.NewRecorder()
		h.geoUpdate(w, httptest.NewRequest("POST", coreapi.PathGeoUpdate, nil))
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		b.Fatal("geoUpdate did not start")
	}
	defer func() {
		close(release)
		shutdown()
		<-updateDone
	}()

	ruleBody, err := json.Marshal(coreapi.RuleChange{
		Revision: coreapi.RuleRevision{ConfigHash: h.hash, AppliedAt: h.appliedAt},
		Disabled: map[int]bool{0: true},
	})
	if err != nil {
		b.Fatal(err)
	}

	b.Run("general", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			w := httptest.NewRecorder()
			h.general(w, httptest.NewRequest("PATCH", coreapi.PathGeneral, strings.NewReader(`{"mode":"rule"}`)))
			if w.Code != http.StatusNoContent {
				b.Fatalf("general status = %d", w.Code)
			}
		}
	})

	b.Run("rulesDisable", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			w := httptest.NewRecorder()
			h.rulesDisable(w, httptest.NewRequest("POST", coreapi.PathRulesDisable, bytes.NewReader(ruleBody)))
			if w.Code != http.StatusNoContent {
				b.Fatalf("rulesDisable status = %d", w.Code)
			}
		}
	})
}
