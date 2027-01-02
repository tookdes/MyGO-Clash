package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

// The private transport lies, drops the acknowledgement, or disconnects at
// the commit boundary. Count real POSTs, not just the final Ready bit.
func TestActivationTransaction(t *testing.T) {
	for _, scenario := range []string{"cancel after commit", "corrupt success", "untagged 400", "lost rejection", "late rejection", "missing ack", "wrong revision", "unclaimed", "partial", "preflight edit", "late edit", "downgrade", "claim lost", "cancel preflight"} {
		t.Run(scenario, func(t *testing.T) {
			var mu sync.Mutex
			var calls int
			var a *App
			var candidate profiles.Profile
			var interruptedID string
			var busy bool
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h := coreapi.Health{PID: 42, StartedAt: time.Now(), Features: 1, ApplyGate: "initial"}
			edit := func() {
				if err := a.profiles.SetContent(candidate.UID, []byte("proxies: []\nproxy-groups: []\nrules: ['MATCH,REJECT']\n")); err != nil {
					t.Error(err)
				}
			}
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				id := r.URL.Query().Get("apply")
				x := h
				if busy {
					x.Stage = "verify"
				}
				if calls == 1 && scenario == "downgrade" {
					x.ApplyGate = ""
				}
				if calls == 1 && scenario == "cancel preflight" {
					cancel()
				}
				if calls == 1 && scenario == "preflight edit" {
					edit()
				}
				if busy || x.Receipt != nil && x.Receipt.ID != id {
					x.Receipt = nil
				}
				if busy || x.Rejected != nil && x.Rejected.ID != id {
					x.Rejected = nil
				}
				if calls == 2 && scenario == "wrong revision" {
					x.AppliedAt = x.AppliedAt.Add(time.Second)
				}
				_ = json.NewEncoder(w).Encode(x)
			})
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				var req coreapi.ApplyRequest
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("missing request")
					return
				}
				mu.Lock()
				defer mu.Unlock()
				calls++
				if req.ID == "" || req.Gate == "" || req.Gate != h.ApplyGate {
					t.Error("bad claim")
				}
				if calls == 2 && scenario == "unclaimed" {
					interruptedID = req.ID
					fmt.Fprint(w, `{`)
					return
				}
				if calls == 3 && (scenario == "claim lost" && req.ID == interruptedID || scenario != "claim lost" && (scenario != "unclaimed" || req.ID != interruptedID)) {
					t.Error("extra commit or lost idempotency key")
				}
				h.ApplyGate = fmt.Sprintf("token-%d", calls)
				if calls == 2 && scenario == "claim lost" {
					interruptedID = req.ID
					w.WriteHeader(409)
					_ = json.NewEncoder(w).Encode(coreapi.ErrorBody{Message: "superseded", ClaimLostID: req.ID})
					return
				}
				if calls == 2 && (scenario == "lost rejection" || scenario == "late rejection") {
					h.Rejected = &coreapi.ApplyRejection{ID: req.ID, Status: 400}
					busy = scenario == "late rejection"
					fmt.Fprint(w, `{`)
					return
				}
				sum := sha256.Sum256([]byte(req.Config))
				h.AppliedAt, h.ConfigHash = time.Now(), hex.EncodeToString(sum[:])
				res := coreapi.ApplyResponse{ID: req.ID, ConfigHash: h.ConfigHash, AppliedAt: h.AppliedAt, MixedChecked: true, MixedPort: 7897, MixedRepairPort: 7897, TunEnabled: new(bool)}
				h.Receipt = &res
				if calls == 2 {
					switch scenario {
					case "cancel after commit":
						cancel()
						fmt.Fprint(w, `{`)
						return
					case "corrupt success":
						wrong := res
						wrong.ConfigHash = "wrong"
						_ = json.NewEncoder(w).Encode(wrong)
						return
					case "untagged 400":
						http.Error(w, "not a parser receipt", 400)
						return
					case "missing ack":
						h.Receipt = nil
						http.Error(w, `{"message":"invalid","rejectedId":"wrong"}`, 400)
						return
					case "wrong revision":
						fmt.Fprint(w, `{`)
						return
					case "late edit":
						edit()
					case "partial":
						res.MixedChecked, res.MixedPort, res.MixedError = false, 0, "handshake failed"
					}
				}
				_ = json.NewEncoder(w).Encode(res)
			})
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
			var l *startupLauncher
			mu.Lock() // publish fixture references to the already running server
			a, l = startupApp(t, mux)
			a.ready = make(chan struct{})
			close(a.ready)
			prev, _ := a.profiles.Current()
			var err error
			candidate, err = a.profiles.Create(t.Context(), profiles.NewProfile{Type: profiles.TypeLocal, Name: "other", Content: "proxies: []\nproxy-groups: []\nrules: ['MATCH,DIRECT']\n"})
			mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if err = a.core.Start(t.Context(), l); err != nil || !a.snapshot().Ready {
				t.Fatal("startup", err)
			}
			err = (Profiles{a}).Activate(ctx, candidate.UID)
			stopTimers := func() *applyRecovery {
				a.applyMu.Lock()
				defer a.applyMu.Unlock()
				if a.mixedRetry != nil {
					a.mixedRetry.timer.Stop()
				}
				if a.applyRetry != nil {
					a.applyRetry.timer.Stop()
				}
				return a.applyRetry
			}
			defer stopTimers()
			p := stopTimers()
			cur, _ := a.profiles.Current()
			got := a.snapshot()
			wantCalls := 2
			switch scenario {
			case "preflight edit", "downgrade", "cancel preflight":
				if scenario == "cancel preflight" && (!errors.Is(err, context.Canceled) || p != nil) {
					t.Fatal("canceled request scheduled a new write", err)
				}
				wantCalls = 1
				if err == nil || !got.Ready || got.ProfileUID != prev.UID || (scenario == "preflight edit") != (cur.UID == candidate.UID) {
					t.Fatal("failed preflight displaced previous state or newer edit", err, cur.UID)
				}
			case "late edit":
				if err == nil || cur.UID != candidate.UID || got.Ready || got.ProfileUID == candidate.UID {
					t.Fatal("finalized stale edit", err)
				}
			case "lost rejection":
				var api *coreapi.APIError
				if !errors.As(err, &api) || api.Status != 400 || cur.UID != prev.UID || !got.Ready || got.ProfileUID != prev.UID || p != nil {
					t.Fatal("lost negative receipt", err)
				}
			case "partial":
				if err == nil || cur.UID != candidate.UID || got.ProfileUID != candidate.UID || got.Ready || p != nil || a.mixedRetry == nil {
					t.Fatal("replayed partial commit instead of local repair", err)
				}
			case "missing ack", "wrong revision", "unclaimed", "late rejection", "claim lost":
				var rejected *profileApplyError
				if err == nil || errors.As(err, &rejected) || cur.UID != candidate.UID || got.Ready || p == nil || (p.id == "") != (scenario == "claim lost") {
					t.Fatal("ambiguous receipt treated as rejection or success", err)
				}
				mu.Lock()
				busy = false
				mu.Unlock()
				err = a.runApply(t.Context(), nil, false, nil, 0, p)
				cur, _ = a.profiles.Current()
				switch scenario {
				case "unclaimed", "claim lost":
					wantCalls = 3
					if err != nil || !a.snapshot().Ready || cur.UID != candidate.UID {
						t.Fatal("failed to reclaim unconsumed gate", err)
					}
				case "late rejection":
					a.reapply.Lock()
					queued := a.reapply.timer != nil
					a.reapply.Unlock()
					live := a.snapshot()
					if err == nil || cur.UID != prev.UID || queued || !live.Ready || live.ProfileUID != prev.UID || live.MixedPort != 7897 || a.mixedID == "" {
						t.Fatal("late rejection must resume the verified prior revision without replay", err)
					}
				default:
					if err == nil || a.snapshot().Ready || cur.UID != candidate.UID {
						t.Fatal("unknown receipt was promoted", err)
					}
				}
			default:
				if err != nil || !got.Ready || got.ProfileUID != candidate.UID || cur.UID != candidate.UID || p != nil {
					t.Fatal("not finalized from verified receipt", err)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if calls != wantCalls || l.starts.Load() != 1 {
				t.Fatal("unexpected replay/restart", calls, l.starts.Load())
			}
		})
	}
}
