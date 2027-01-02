package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

// A private IPC peer with one confirmed live revision. Fail the second
// transport independently of the second transaction's actual outcome.
type receiptPeer struct {
	sync.Mutex
	h                           coreapi.Health
	posts, probes               int
	busy, free                  bool
	reject                      int
	afterPost, duringSelections func()
}

func receiptApp(t *testing.T) (*App, *receiptPeer) {
	t.Helper()
	p := &receiptPeer{h: coreapi.Health{PID: 42, StartedAt: time.Now(), Features: 1, ApplyGate: "gate-0"}}
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
		p.Lock()
		defer p.Unlock()
		h := p.h
		id := r.URL.Query().Get("apply")
		if p.busy {
			h.Stage = "preflight"
		}
		if p.busy || h.Receipt != nil && id != h.Receipt.ID {
			h.Receipt = nil
		}
		if p.busy || h.Rejected != nil && id != h.Rejected.ID {
			h.Rejected = nil
		}
		_ = json.NewEncoder(w).Encode(h)
	})
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		var req coreapi.ApplyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		p.Lock()
		defer p.Unlock()
		if req.Gate != p.h.ApplyGate || req.ID == "" {
			t.Error("bad transaction identity")
		}
		p.posts++
		p.h.ApplyGate = fmt.Sprintf("gate-%d", p.posts)
		p.h.Rejected = nil
		if p.posts == 2 && p.reject != 0 {
			p.h.Rejected = &coreapi.ApplyRejection{ID: req.ID, Status: p.reject, BindRetry: p.reject == 409}
			if p.afterPost != nil {
				p.afterPost()
			} else {
				p.busy = true
			}
			fmt.Fprint(w, `{`)
			return
		}
		sum := sha256.Sum256([]byte(req.Config))
		p.h.ConfigHash, p.h.AppliedAt = hex.EncodeToString(sum[:]), time.Now()
		p.h.Receipt = &coreapi.ApplyResponse{ID: req.ID, ConfigHash: p.h.ConfigHash, AppliedAt: p.h.AppliedAt, MixedPort: 7897, MixedRepairPort: 7897, MixedChecked: true, TunEnabled: new(bool)}
		if p.posts == 2 && p.afterPost != nil {
			p.afterPost()
		}
		_ = json.NewEncoder(w).Encode(p.h.Receipt)
	})
	mux.HandleFunc(coreapi.PathRetryBind, func(w http.ResponseWriter, r *http.Request) {
		p.Lock()
		defer p.Unlock()
		var id string
		if json.NewDecoder(r.Body).Decode(&id) != nil || p.h.Rejected == nil || id != p.h.Rejected.ID {
			t.Error("wrong conflict target")
		}
		p.probes++
		_ = json.NewEncoder(w).Encode(p.free)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		p.Lock()
		defer p.Unlock()
		if p.posts == 2 && p.duringSelections != nil {
			p.duringSelections()
		}
		fmt.Fprint(w, `{"proxies":{}}`)
	})
	a, l := startupApp(t, mux)
	a.ready = make(chan struct{})
	close(a.ready)
	if err := a.core.Start(t.Context(), l); err != nil || !a.snapshot().Ready {
		t.Fatal("initial receipt", err)
	}
	return a, p
}

func TestCommittedSupersededAtBudgetLimit(t *testing.T) {
	for _, where := range []string{"commit", "selection", "route ABA"} {
		t.Run(where, func(t *testing.T) {
			a, peer := receiptApp(t)
			cur, _ := a.profiles.Current()
			edit := func(name string) {
				if err := a.profiles.SetContent(cur.UID, syncSubscription(name)); err != nil {
					t.Error(err)
				}
			}
			edit("candidate")
			change := func() { edit("replacement") }
			peer.Lock()
			switch where {
			case "commit":
				peer.afterPost = change
			case "selection":
				peer.duringSelections = change
			case "route ABA":
				peer.afterPost = func() {
					for range 2 {
						if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.StrictRoute = !s.Tun.StrictRoute }); err != nil {
							t.Error(err)
						}
					}
				}
			}
			peer.Unlock()
			a.applyMu.Lock()
			plan := applyPlan{}
			if where == "route ABA" {
				f := a.tunFence()
				plan.listener = &f
			} else {
				plan.retry = &applyRecovery{client: a.core.Control(), epoch: a.tunEpoch.Load(), failures: maxApplyFailures - 1}
				a.applyRetry = plan.retry
			}
			err := a.applyLocked(t.Context(), plan)
			bad := a.applyRetry != nil || a.pausedProbe != nil || a.applyPaused != nil || a.snapshot().Ready || a.core.State().Status == coremgr.StatusError || a.mixedID != "" || a.tunOwner != nil
			a.applyMu.Unlock()
			if !errors.Is(err, context.Canceled) || bad {
				t.Fatal("superseded commit published or charged as failure", err, a.core.State().Status, a.snapshot().ApplyPaused)
			}
			awaitNative(t, "new intent at normal debounce", func() bool { return a.snapshot().Ready })
			peer.Lock()
			defer peer.Unlock()
			if peer.posts != 3 || !a.profiles.CurrentGeneration(a.runtimeConfig().Generation) {
				t.Fatal("did not commit only the latest intent", peer.posts)
			}
		})
	}
}

func TestLateRejectionResumesVerifiedListeners(t *testing.T) {
	for _, tc := range []string{"live", "other ID", "other time", "other hash", "unverified listener", "released bind"} {
		t.Run(tc, func(t *testing.T) {
			a, peer := receiptApp(t)
			old := a.snapshot()
			id := a.mixedID
			peer.Lock()
			peer.reject = 422
			if tc == "released bind" {
				peer.reject = 409
			}
			peer.Unlock()
			if tc == "live" {
				cur, _ := a.profiles.Current()
				if err := a.profiles.SetContent(cur.UID, syncSubscription("candidate")); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.applyTo(t.Context(), nil, false); err == nil || a.snapshot().Ready {
				t.Fatal("missing response promoted", err)
			}
			a.applyMu.Lock()
			p := a.applyRetry
			if p != nil {
				p.timer.Stop()
			}
			a.applyMu.Unlock()
			if p == nil || p.id == "" {
				t.Fatal("no outstanding transaction")
			}
			peer.Lock()
			peer.busy = false
			switch tc {
			case "other ID":
				peer.h.Receipt.ID = "foreign"
			case "other time":
				peer.h.AppliedAt = peer.h.AppliedAt.Add(time.Second)
				peer.h.Receipt.AppliedAt = peer.h.AppliedAt
			case "other hash":
				peer.h.ConfigHash = "foreign"
				peer.h.Receipt.ConfigHash = "foreign"
			case "unverified listener":
				peer.h.Receipt.MixedChecked = false
			}
			peer.Unlock()
			if tc == "released bind" {
				a.applyMu.Lock()
				p.failures = maxApplyFailures
				a.scheduleApplyRecovery(p)
				a.applyMu.Unlock()
				if !p.timer.Stop() {
					t.Fatal("missing pause probe")
				}
				a.probePausedApply(p)
				q := a.pausedProbe
				if q == nil || q.bindID != p.id || !q.sawBusy || !q.timer.Stop() || !a.snapshot().Ready {
					t.Fatal("lost first conflict evidence at pause")
				}
				peer.Lock()
				peer.free = true
				peer.Unlock()
				a.probePausedApply(q)
				peer.Lock()
				defer peer.Unlock()
				if peer.posts != 3 || peer.probes != 1 || a.snapshot().ApplyPaused || !a.snapshot().Ready {
					t.Fatal("released port did not recover", peer.posts, peer.probes)
				}
				return
			}
			var api *coreapi.APIError
			if err := a.runApply(t.Context(), nil, false, nil, 0, p); !errors.As(err, &api) || api.Status != 422 {
				t.Fatal("lost rejection", err)
			}
			live := tc == "live"
			got := a.snapshot()
			if got.Ready != live || (a.core.Client() != nil) != live || a.applyRetry != nil || !got.AppliedAt.Equal(old.AppliedAt) {
				t.Fatal("wrong status or replay", got.Ready)
			}
			if live && (a.mixedID != id || a.mixedPort != old.MixedPort || a.tunOwner != a.core.Client() || got.Core.Session <= old.Core.Session) {
				t.Fatal("lost live listener ownership")
			}
			peer.Lock()
			defer peer.Unlock()
			if peer.posts != 2 {
				t.Fatal("replayed previous YAML", peer.posts)
			}
		})
	}
}

func TestCanceledRPCConfirmedRejectionRollback(t *testing.T) {
	a, peer := receiptApp(t)
	prev, _ := a.profiles.Current()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(syncSubscription("invalid")) }))
	defer srv.Close()
	p := profiles.Profile{UID: "remote", Type: profiles.TypeRemote, Name: "remote", URL: srv.URL}
	putPeerItem(t, a, p, "prior")
	if err := a.profiles.SetCurrent(p.UID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Subscriptions.Rollback = true }); err != nil {
		t.Fatal(err)
	}
	if _, err := a.profiles.Update(t.Context(), p.UID, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	peer.Lock()
	peer.reject = 400
	peer.afterPost = cancel
	peer.Unlock()
	err := a.applyTo(ctx, nil, false)
	var api *coreapi.APIError
	if !errors.As(err, &api) || api.Status != 400 || ctx.Err() == nil {
		t.Fatal("negative receipt not recovered", err)
	}
	// A deferred automatic activation must not turn A into A->B->A or
	// destroy the pending update's one-shot fallback.
	a.applyMu.Lock()
	a.applyPaused = a.core.Control()
	a.applyMu.Unlock()
	if err := (Profiles{a}).Activate(from(t.Context(), "wifi"), prev.UID); !errors.Is(err, errApplyDeferred) {
		t.Fatal(err)
	}
	if _, err := a.profiles.Patch(p.UID, profiles.Patch{Option: &profiles.Option{UpdateInterval: 60}}); err != nil {
		t.Fatal(err)
	}
	if !a.rollbackRejectedApply(err) || a.rollbackRejectedApply(err) {
		t.Fatal("lost or repeated conditional rollback")
	}
	got, err := a.profiles.Content(p.UID)
	if err != nil || !bytes.Equal(got, syncSubscription("prior")) {
		t.Fatal("wrong restored version", err)
	}
}

func TestLocalFeatureRefusalDoesNotSpendBudget(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"pid":42,"applyGate":"older","features":0}`)
	})
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		t.Error("sent unsupported request")
		http.Error(w, "invalid", 400)
	})
	a, l := startupApp(t, mux)
	cur, _ := a.profiles.Current()
	if _, _, err := a.settings.Update(func(s *config.Settings) {
		s.ProxySequences = []coreapi.Sequence{{Enabled: true, ProfileUID: cur.UID, Group: "G", Order: []string{"B", "A"}}}
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.core.Start(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	err := a.applyConfig(t.Context())
	var ambiguous *preserveIntentError
	if !errors.Is(err, coremgr.ErrUnsupportedApply) || errors.As(err, &ambiguous) || a.runtimeFence().intent != 0 || a.applyRetry != nil || a.snapshot().ApplyPaused {
		t.Fatal("unsupported features became a remote failure", err)
	}
}

func TestLateBindCreditCannotReplenishItself(t *testing.T) {
	a := newDashTestApp(t)
	p := &applyRecovery{receiptOnly: true, failures: maxApplyFailures, id: "conflict", bindResumed: true}
	err := p.reject(&coreapi.APIError{Status: 409, RejectedID: p.id, BindRetryID: p.id})
	a.prepareApplyRetry(p, err, 7897)
	if p.bindID == "" || p.sawBusy || p.failures != maxApplyFailures || p.conflicts != 1 {
		t.Fatal("lost target, counted a read as a full attempt or renewed busy credit")
	}
}

func TestStaleMixedOutageCannotBlockCurrentRepair(t *testing.T) {
	a, _ := receiptApp(t)
	a.applyMu.Lock()
	p := &mixedOutage{client: a.core.Control(), id: a.mixedID, port: a.mixedPort}
	a.mixedRetry = p
	a.scheduleMixedRepair(p)
	p.timer.Stop()
	a.reconcile.intent.Add(1)
	a.applyMu.Unlock()
	a.resumeMixed(p)
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if a.mixedRetry != nil {
		t.Fatal("stale outage still occupies the repair slot")
	}
	a.markMixedOffline(a.core.Control(), errors.New("current outage"))
	if a.mixedRetry == nil || a.mixedRetry == p || !a.mixedRetry.timer.Stop() {
		t.Fatal("new outage not scheduled")
	}
}
