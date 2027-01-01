package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"rsc.io/qr"
)

func TestImportReviewsURLBeforeConnection(t *testing.T) {
	a, _ := startupApp(t, nil)
	a.ready = make(chan struct{})
	close(a.ready)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(503) }))
	defer server.Close()
	u := server.URL + "/sub?q=fixture"
	code, err := qr.Encode(u, qr.M)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeQRCode(code.PNG())
	if err != nil {
		t.Fatal(err)
	}
	before := a.profiles.List()
	for _, draft := range []string{" " + u + "\r\n", decoded} {
		out, err := (Profiles{a}).importText(t.Context(), draft)
		if err != nil || out.local != nil || out.remote != u || requests.Load() != 0 {
			t.Fatalf("URL used before confirmation: %v", err)
		}
		m := newMainUI(a)
		s := &m.profs
		s.ensure()
		s.url.Set(draft)
		s.dlgWithPxy.Set(true)
		s.dlgInsec.Set(true)
		m.finishProfileImport(out, draft)
		if !s.dialog.Peek() || s.dlgUID.Peek() != "" || s.dlgType.Peek() != 0 || s.dlgURL.Peek() != u || s.dlgWithPxy.Peek() || s.dlgInsec.Peek() {
			t.Fatal("not a fresh remote dialog")
		}
		s.dlgURL.Set("new edit")
		m.finishProfileImport(out, "")
		if s.dlgURL.Peek() != "new edit" || s.url.Peek() != draft {
			t.Fatal("late QR replaced an edit")
		}
	}
	if after := a.profiles.List(); len(after.Items) != len(before.Items) || after.Current != before.Current {
		t.Fatal("unconfirmed import changed store")
	}
	local, err := (Profiles{a}).importText(t.Context(), "proxies: []\nrules: ['MATCH,REJECT']")
	if err != nil || local.local == nil || local.local.Type != profiles.TypeLocal || local.remote != "" {
		t.Fatalf("local import changed: %v", err)
	}
}

func TestInitialSyncGate(t *testing.T) {
	for _, scenario := range []string{"ready", "cancel", "timeout", "manual"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var ch chan struct{}
				if scenario != "manual" {
					ch = make(chan struct{})
				}
				done := make(chan bool, 1)
				go func() { done <- waitForInitialSync(ctx, ch) }()
				synctest.Wait()
				if ch != nil {
					time.Sleep(8 * time.Second)
					synctest.Wait()
					select {
					case <-done:
						t.Fatal("refresh raced startup")
					default:
					}
				}
				switch scenario {
				case "ready":
					close(ch)
				case "timeout":
					time.Sleep(12 * time.Second)
				case "cancel":
					cancel()
				}
				synctest.Wait()
				select {
				case got := <-done:
					if got != (scenario != "cancel") {
						t.Fatal(got)
					}
				default:
					t.Fatal("startup remained blocked")
				}
			})
		})
	}
}

func TestInitialSyncGateOnlyForSyncedProfiles(t *testing.T) {
	a, _ := newSyncTestApp(t)
	defer a.syncer.stop()
	for _, tc := range []struct {
		interval int
		category string
		wait     bool
	}{{0, "profiles", false}, {5, "dns", false}, {5, "profiles", true}} {
		if _, _, err := a.settings.Update(func(st *config.Settings) {
			st.Sync.IntervalMinutes = tc.interval
			st.Sync.Categories = []string{tc.category}
		}); err != nil {
			t.Fatal(err)
		}
		done := a.syncer.start()
		if (done != nil) != tc.wait {
			t.Fatal(tc)
		}
		a.syncer.stop()
		if done != nil {
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("canceled account blocked startup")
			}
		}
	}
}

func TestSecondaryBindOnlyProbesWhileOccupied(t *testing.T) {
	var applies, probes atomic.Int32
	var free atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		var req coreapi.ApplyRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.ID == "" {
			t.Error("no id")
		}
		applies.Add(1)
		if !free.Load() {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(coreapi.ErrorBody{Message: "DNS UDP: occupied", BindRetryID: req.ID})
			return
		}
		fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
	})
	mux.HandleFunc(coreapi.PathRetryBind, func(w http.ResponseWriter, r *http.Request) {
		var id string
		if json.NewDecoder(r.Body).Decode(&id) != nil || strings.TrimSpace(id) == "" {
			t.Error("no id")
		}
		probes.Add(1)
		_ = json.NewEncoder(w).Encode(free.Load())
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
	a, l := startupApp(t, mux)
	ctx := t.Context()
	if err := a.core.Start(ctx, l); err != nil {
		t.Fatal(err)
	}
	a.applyMu.Lock()
	p := a.applyRetry
	if p != nil {
		p.timer.Stop()
	}
	a.applyMu.Unlock()
	if p == nil || p.bindID == "" || p.id != "" || p.conflicts != 1 {
		t.Fatal("missing private probe")
	}
	for range 10 {
		if a.retryBindReady(ctx, p) {
			t.Fatal("retried while occupied")
		}
	}
	if applies.Load() != 1 || probes.Load() != 10 || a.snapshot().Ready {
		t.Fatal("configuration replay")
	}
	free.Store(true)
	if !a.retryBindReady(ctx, p) {
		t.Fatal("missing availability")
	}
	if err := a.runApply(ctx, nil, false, nil, 0, p); err != nil || applies.Load() != 2 || !a.snapshot().Ready {
		t.Fatal(err)
	}
	// No post-pause busy sample: the actual fifth 409 must be enough
	// when the other program exits before the first 15-minute probe.
	a.applyMu.Lock()
	paused := &applyRecovery{client: a.core.Control(), epoch: a.tunEpoch.Load(), conflicts: 4, failures: 4, bindID: p.bindID}
	a.prepareApplyRetry(paused, &coreapi.APIError{Status: http.StatusConflict}, 7897)
	a.scheduleApplyRecovery(paused)
	a.applyMu.Unlock()
	if !paused.timer.Stop() {
		t.Fatal("no probe after fifth rejection")
	}
	// A rejected TUN request can advance the epoch without applying any
	// new configuration. The old callback must not send, or strand the pause.
	a.tunEpoch.Add(1)
	a.probePausedApply(paused)
	if a.pausedProbe == nil || a.pausedProbe == paused || a.pausedProbe.epoch != a.tunEpoch.Load() || !a.pausedProbe.timer.Stop() || applies.Load() != 2 {
		t.Fatal("TUN change lost the paused check or replayed a stale apply")
	}
	paused = a.pausedProbe
	a.probePausedApply(paused)
	if applies.Load() != 3 || a.snapshot().ApplyPaused {
		t.Fatal("release before first probe was missed")
	}
	applies.Store(2)
	a.applyMu.Lock()
	paused = &applyRecovery{client: a.core.Control(), epoch: a.tunEpoch.Load(), conflicts: 5, failures: 5, bindID: p.bindID}
	a.scheduleApplyRecovery(paused)
	a.applyMu.Unlock()
	probe := func() {
		t.Helper()
		if a.applyRetry != nil || a.pausedProbe != paused || !paused.timer.Stop() {
			t.Fatal("unbounded full retry or no light probe")
		}
		a.probePausedApply(paused)
	}
	probe()
	probe()
	if applies.Load() != 2 {
		t.Fatal("always-free port rearmed expensive retries")
	}
	free.Store(false)
	probe()
	if applies.Load() != 2 || !a.snapshot().ApplyPaused {
		t.Fatal("reloaded while still busy")
	}
	free.Store(true)
	probe()
	if applies.Load() != 3 || a.applyRetry != nil || a.pausedProbe != nil || a.snapshot().ApplyPaused || !a.snapshot().Ready {
		t.Fatal("verified release did not recover")
	}
	a.probePausedApply(paused)
	if applies.Load() != 3 {
		t.Fatal("stale probe applied again")
	}
}
