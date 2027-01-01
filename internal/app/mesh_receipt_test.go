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

// Exercise sendApply over a fake private core. Do not enable any real mesh
// watcher: build two immutable requests with exactly the same peer table.
func TestEasyTierLateApplyReceipt(t *testing.T) {
	for _, magic := range []bool{false, true} {
		t.Run(fmt.Sprint(magic), func(t *testing.T) {
			var busy atomic.Bool
			var requests, checks atomic.Int32
			var ack atomic.Pointer[coreapi.ApplyResponse]
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
				h := coreapi.Health{PID: 42, Features: 1}
				if id := r.URL.Query().Get("apply"); id != "" {
					checks.Add(1)
					if busy.Load() {
						h.Stage = "listeners"
					} else {
						h.Receipt = ack.Load()
						h.ConfigHash = h.Receipt.ConfigHash
						h.AppliedAt = time.Now()
					}
				}
				_ = json.NewEncoder(w).Encode(h)
			})
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				var req coreapi.ApplyRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
					t.Error("missing apply identity", err)
					w.WriteHeader(400)
					return
				}
				on := false
				sum := sha256.Sum256([]byte(req.Config))
				res := &coreapi.ApplyResponse{ID: req.ID, ConfigHash: hex.EncodeToString(sum[:]), MixedPort: 7897, TunEnabled: &on}
				ack.Store(res)
				if requests.Add(1) == 2 {
					fmt.Fprint(w, `{`)
					return
				}
				_ = json.NewEncoder(w).Encode(res)
			})
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
			a, l := startupApp(t, mux)
			ctx := t.Context()
			if err := a.core.Start(ctx, l); err != nil {
				t.Fatal(err)
			}
			a.applyMu.Lock()
			defer a.applyMu.Unlock()
			e := config.EasyTier{Mode: "system", MagicDNS: magic}
			routes := appliedRoutes{easyTier: meshInput(e, coreapi.EasyTierStatus{Source: "system", BackendState: "Running", IPv4: "10.5.2.1", NativePrefix: "10.5.2.0/24", Peers: []coreapi.EasyTierPeer{{Hostname: "nas", IPv4: "10.5.2.2"}}})}
			makeReq := func() coreapi.ApplyRequest {
				cfg, err := a.et.coreConfig(e, routes)
				if err != nil {
					t.Fatal(err)
				}
				return coreapi.ApplyRequest{Config: "mixed-port: 7897\n", EasyTier: cfg}
			}
			p := &applyRecovery{client: a.core.Control()}
			busy.Store(true)
			one := makeReq()
			if _, err := a.sendApply(ctx, one, p); err == nil || p.id == "" {
				t.Fatal("did not simulate interrupted receipt", err)
			}
			id := p.id
			busy.Store(false)
			two := makeReq()
			res, err := a.sendApply(ctx, two, p)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("magic=%v same fingerprint=%v apply=%d (excl startup) checks=%d returned original receipt=%v", magic, fingerprint(one) == fingerprint(two), requests.Load()-1, checks.Load(), id == res.ID)
			if magic {
				if one.EasyTier.DNS.Revision == 0 || two.EasyTier.DNS.Revision <= one.EasyTier.DNS.Revision {
					t.Fatal("fingerprint mutated live revisions")
				}
				if len(two.EasyTier.DNS.Hosts) != 1 {
					t.Fatal("missing peer table")
				}
				changed := *two.EasyTier.DNS
				changed.Hosts = nil
				mesh := *two.EasyTier
				mesh.DNS = &changed
				other := two
				other.EasyTier = &mesh
				if fingerprint(two) == fingerprint(other) {
					t.Fatal("changed DNS records incorrectly matched a stale commit")
				}
			}
			if requests.Load() != 2 || checks.Load() != 2 || res.ID != id {
				t.Error("a committed request was replayed")
			}
		})
	}
}
