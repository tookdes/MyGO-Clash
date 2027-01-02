package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestMixedRecheckBoundToCommit(t *testing.T) {
	var repairs atomic.Int32
	var fail atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		var req coreapi.ApplyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		fmt.Fprintf(w, `{"id":%q,"mixedPort":7897,"mixedChecked":true,"tunEnabled":false}`, req.ID)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
	mux.HandleFunc(coreapi.PathRepairMixed, func(w http.ResponseWriter, r *http.Request) {
		repairs.Add(1)
		if fail.Load() {
			http.Error(w, "listener unavailable", 503)
			return
		}
		w.WriteHeader(204)
	})
	a, l := startupApp(t, mux)
	if err := a.core.Start(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	session, c := a.core.Checks()
	a.repairMixed(session, c, "stale")
	a.repairMixed(session, c, a.mixedID)
	if repairs.Load() != 1 || !a.snapshot().Ready || l.starts.Load() != 1 {
		t.Fatal("wrong session or unexpected restart")
	}
	fail.Store(true)
	a.repairMixed(session, c, a.mixedID)
	if a.snapshot().Ready || a.applyRetry == nil || session.Err() == nil {
		t.Fatal("failed repair left a ready session")
	}
	a.applyRetry.timer.Stop()
}

func TestLostApplyReceipt(t *testing.T) {
	for _, tc := range []string{"committed", "pending", "paused", "paused changed", "stale", "wrong process", "different hash"} {
		t.Run(tc, func(t *testing.T) {
			var requests atomic.Int32
			var ack atomic.Pointer[coreapi.ApplyResponse]
			var busy atomic.Bool
			paused := tc == "paused" || tc == "paused changed"
			busy.Store(tc == "pending" || paused)
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
				h := coreapi.Health{PID: 42, Features: 1}
				if id := r.URL.Query().Get("apply"); id != "" {
					res := *ack.Load()
					if res.ID != id {
						t.Error("wrong apply request ID")
					}
					h.Receipt, h.AppliedAt, h.ConfigHash = &res, time.Now(), res.ConfigHash
					switch tc {
					case "stale":
						res.ID = "older"
					case "wrong process":
						h.PID++
					case "different hash":
						h.ConfigHash = "another"
					}
					if busy.Load() {
						h.Stage, h.Receipt = "listeners", nil
					}
				}
				_ = json.NewEncoder(w).Encode(h)
			})
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				var req coreapi.ApplyRequest
				if json.NewDecoder(r.Body).Decode(&req) != nil || req.ID == "" {
					t.Error("missing apply identity")
				}
				sum := sha256.Sum256([]byte(req.Config))
				on := false
				ack.Store(&coreapi.ApplyResponse{ID: req.ID, ConfigHash: hex.EncodeToString(sum[:]), MixedPort: 7897, TunEnabled: &on})
				fmt.Fprint(w, `{`) // committed, response interrupted
			})
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
			a, l := startupApp(t, mux)
			if err := a.core.Start(t.Context(), l); err != nil {
				t.Fatal(err)
			}
			if a.snapshot().Ready != (tc == "committed") {
				t.Fatalf("incorrect initial result: %+v", a.snapshot())
			}
			a.applyMu.Lock()
			p := a.applyRetry
			if p != nil {
				p.timer.Stop()
			}
			a.applyMu.Unlock()
			if paused {
				if p == nil {
					t.Fatal("missing receipt reconciliation")
				}
				a.applyMu.Lock()
				p.failures = maxApplyFailures
				a.scheduleApplyRecovery(p)
				a.applyMu.Unlock()
				if a.pausedProbe != p || !p.timer.Stop() {
					t.Fatal("no read-only probe scheduled")
				}
				a.probePausedApply(p)
				if a.pausedProbe != p || !p.timer.Stop() || !a.snapshot().ApplyPaused {
					t.Fatal("busy endpoint reopened the circuit")
				}
				if tc == "paused changed" {
					if _, _, err := a.settings.Update(func(s *config.Settings) { s.Clash.MixedPort++ }); err != nil {
						t.Fatal(err)
					}
				}
				busy.Store(false)
				a.probePausedApply(p)
				if a.snapshot().Ready != (tc == "paused") || a.snapshot().ApplyPaused != (tc == "paused changed") || a.pausedProbe != nil {
					t.Fatal("late receipt not bound to original intent", a.snapshot())
				}
				a.applyMu.Lock()
				a.clearApplyPause()
				a.applyMu.Unlock()
			}
			if tc == "pending" {
				intent := a.runtimeFence().intent
				busy.Store(false)
				if p == nil {
					t.Fatal("no reconciliation scheduled")
				}
				if err := a.runApply(t.Context(), nil, false, nil, 0, p); err != nil || !a.snapshot().Ready {
					t.Fatal("lost late commit", err)
				}
				if intent == 0 || a.runtimeFence().intent != intent {
					t.Fatal("read-only confirmation advanced the same request twice")
				}
			}
			if requests.Load() != 1 || l.starts.Load() != 1 {
				t.Fatal("replayed an accepted request or restarted the core")
			}
		})
	}
}

func TestApplyRetryOnlyForTransientCurrentRequest(t *testing.T) {
	for _, status := range []int{400, 409, 422, 424, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			mux := http.NewServeMux()
			var n atomic.Int32
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				if n.Add(1) == 1 {
					http.Error(w, "rejected", status)
					return
				}
				fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
			})
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
			a, l := startupApp(t, mux)
			if err := a.core.Start(t.Context(), l); err != nil {
				t.Fatal(err)
			}
			a.applyMu.Lock()
			p := a.applyRetry
			if p != nil {
				p.timer.Stop()
			}
			a.applyMu.Unlock()
			transient := status != 400 && status != 422
			if transient != (p != nil) || a.snapshot().Ready {
				t.Fatal("incorrect retry decision")
			}
			if !transient {
				return
			}
			if status == 409 { // Manual update beats an already fired retry.
				if err := a.applyConfig(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.runApply(t.Context(), nil, false, nil, 0, p); err != nil || !a.snapshot().Ready || l.starts.Load() != 1 || n.Load() != 2 {
				t.Fatal("retry failed or ran twice", err, n.Load())
			}
		})
	}
}
