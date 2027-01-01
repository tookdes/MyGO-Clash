package app

import (
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

func TestSyncDeferredApplyFinishesBatch(t *testing.T) {
	for _, paused := range []bool{false, true} {
		t.Run(fmt.Sprintf("paused=%t", paused), func(t *testing.T) {
			a, b, _ := peerApps(t)
			for _, peer := range []*App{a, b} {
				if _, _, err := peer.settings.Update(func(st *config.Settings) { st.Sync.Categories = []string{"profiles", "dns"} }); err != nil {
					t.Fatal(err)
				}
			}
			for _, uid := range []string{"obsolete", "survives"} {
				putPeerItem(t, a, profiles.Profile{UID: uid, Name: uid, Type: profiles.TypeLocal}, uid)
			}
			syncPeer(t, a)
			syncPeer(t, b)
			if err := b.profiles.SetCurrentQuiet("obsolete"); err != nil {
				t.Fatal(err)
			}
			if err := a.profiles.Delete("obsolete"); err != nil {
				t.Fatal(err)
			}
			putPeerItem(t, a, profiles.Profile{UID: "fresh", Name: "fresh", Type: profiles.TypeLocal}, "new")
			_, st, err := a.settings.Update(func(s *config.Settings) { s.DNS.DefaultOverride = !s.DNS.DefaultOverride })
			if err != nil {
				t.Fatal(err)
			}
			syncPeer(t, a)
			var attempts atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
			})
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
			host, l := startupApp(t, mux)
			if err := host.core.Start(t.Context(), l); err != nil {
				t.Fatal(err)
			}
			b.core = host.core
			b.et = &easyTierManager{a: b}
			b.ts = newTailscaleManager(b)
			p := &applyRecovery{client: b.core.Control(), epoch: b.tunEpoch.Load(), failures: 3, timer: time.AfterFunc(time.Hour, func() {})}
			defer p.timer.Stop()
			if paused {
				b.applyPaused = p.client
				b.state.ApplyPaused = true
			} else {
				b.applyRetry = p
			}
			r, err := b.syncer.run(t.Context())
			if err != nil {
				t.Fatalf("deferred activation blocked persisted changes: %v", err)
			}
			if !slices.Contains(r.Pulled, pathDNS) || !slices.Contains(r.Pulled, itemPrefix+"obsolete") || b.settings.Get().DNS.DefaultOverride != st.DNS.DefaultOverride {
				t.Fatal("missing pull", r)
			}
			if _, err := b.profiles.Get("obsolete"); err == nil {
				t.Fatal("missed remote deletion")
			}
			if cur, ok := b.profiles.Current(); !ok || cur.UID == "obsolete" {
				t.Fatal("missing current profile")
			}
			if !b.syncer.state.Base[itemPrefix+"obsolete"].Deleted || b.syncer.state.Base[pathDNS].Hash != a.syncer.state.Base[pathDNS].Hash || b.syncer.state.Base[pathOrder].Hash != a.syncer.state.Base[pathOrder].Hash {
				t.Fatal("base was not advanced")
			}
			if attempts.Load() != 1 || paused && (b.applyPaused != p.client || !b.snapshot().ApplyPaused) || !paused && (b.applyRetry != p || p.failures != 3) {
				t.Fatal("automatic sync reset recovery")
			}
			if r := syncPeer(t, b); len(r.Conflicts)+len(r.Pushed)+len(r.Pulled)+len(r.Merged) != 0 {
				t.Fatal("false conflict or replay", r)
			}
		})
	}
}
