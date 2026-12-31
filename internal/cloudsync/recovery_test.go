package cloudsync

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

func interceptDAV(t *testing.T, s *server, d *device, handle func(http.ResponseWriter, *http.Request, http.Handler)) {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handle(w, r, s.Config.Handler)
	}))
	t.Cleanup(proxy.Close)
	c, err := webdav.New(proxy.URL+"/dav/", "ada", "pw", webdav.Options{AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	d.eng.Client = c
}

func TestRotateInterrupted(t *testing.T) {
	for _, mode := range []string{"single503", "offline", "reject", "promotion", "lost-reply", "concurrent-vault"} {
		t.Run(mode, func(t *testing.T) {
			s := newServer(t, true)
			a := withIdentity(newDevice(t, s, "a", "old password", "ask"))
			b := withIdentity(newDevice(t, s, "b", "old password", "ask"))
			a.src.set("profile/x", "preserved")
			a.sync(t)
			b.sync(t)
			oldID := a.eng.Keys.ID
			var wrote atomic.Bool
			var reads, vaultWrites atomic.Int32
			interceptDAV(t, s, a, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
				if strings.HasSuffix(r.URL.Path, "vault.json") && r.Method == "PUT" {
					if vaultWrites.Add(1) == 2 && mode == "promotion" {
						w.WriteHeader(503)
						return
					}
				}
				if strings.HasSuffix(r.URL.Path, manifestFile) {
					if r.Method == "PUT" {
						if mode == "reject" {
							w.WriteHeader(412)
							return
						}
						if mode == "concurrent-vault" {
							if _, err := b.eng.Client.Put(r.Context(), b.eng.p("vault.json"), []byte("other writer"), webdav.Condition{}); err != nil {
								t.Error(err)
							}
							w.WriteHeader(412)
							return
						}
						wrote.Store(true)
						if mode == "lost-reply" {
							h.ServeHTTP(httptest.NewRecorder(), r)
							w.WriteHeader(503)
							return
						}
					}
					if r.Method == "GET" && wrote.Load() && (mode == "offline" || (mode == "single503" && reads.Add(1) == 1)) {
						w.WriteHeader(503)
						return
					}
				}
				h.ServeHTTP(w, r)
			})
			_, err := a.eng.Rotate(t.Context(), "new password", nil, nil)
			if (err == nil) != (mode == "single503" || mode == "lost-reply") {
				t.Fatalf("rotate: %v", err)
			}
			if mode == "concurrent-vault" {
				got, _, err := b.eng.Client.Get(t.Context(), b.eng.p("vault.json"))
				if err != nil || string(got) != "other writer" {
					t.Fatal("clobbered another writer", err)
				}
				return
			}
			b.sync(t)
			pass := "new password"
			if mode == "reject" {
				pass = "old password"
			}
			k, _, err := OpenVault(t.Context(), b.eng.Client, b.eng.Dir, pass, false, false)
			if err != nil || k.ID != b.eng.Keys.ID || (k.ID == oldID) != (mode == "reject") {
				t.Fatal("inconsistent keys", err)
			}
			if b.src.get("profile/x") != "preserved" {
				t.Fatal("content lost")
			}
			// Old clients must see a normal v1 envelope after recovery.
			data, _, err := b.eng.Client.Get(t.Context(), b.eng.p("vault.json"))
			var legacy VaultMeta
			if err != nil || json.Unmarshal(data, &legacy) != nil || legacy.KeyID != k.ID {
				t.Fatal("legacy metadata", err)
			}
			if mode != "reject" {
				if _, err := legacy.Open("old password"); !errors.Is(err, ErrPassphrase) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestWeakETagWritesUseLease(t *testing.T) {
	s := newServer(t, true)
	a := withIdentity(newDevice(t, s, "a", "old password", "ask"))
	var locks atomic.Int32
	interceptDAV(t, s, a, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
		if strings.HasPrefix(r.Header.Get("If-Match"), "W/") {
			t.Error("weak If-Match")
		}
		if r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "lock.json") {
			locks.Add(1)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		if tag := w.Header().Get("ETag"); tag != "" {
			w.Header().Set("ETag", "W/"+tag)
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
	a.src.set("x", "one")
	a.sync(t)
	if !strings.HasPrefix(a.eng.Cache.remote.etag, "W/") {
		t.Fatal("weak cache lost")
	}
	locks.Store(0)
	a.src.set("x", "two")
	a.sync(t)
	if locks.Load() == 0 {
		t.Fatal("manifest didn't take lease")
	}
	if err := ChangePassphrase(t.Context(), a.eng.Client, a.eng.Dir, a.eng.Keys, "changed password"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.eng.Rotate(t.Context(), "new password", nil, nil); err != nil {
		t.Fatal(err)
	}
	if locks.Load() < 3 {
		t.Fatal("missing vault lease")
	}
}

func TestOfflineDeleteAndRebuild(t *testing.T) {
	for _, mode := range []string{"offline", "disabled", "pruned", "rebuild"} {
		t.Run(mode, func(t *testing.T) {
			s := newServer(t, true)
			a := newDevice(t, s, "a", "", "ask")
			b := newDevice(t, s, "b", "", "ask")
			a.src.set("profile/x", "old")
			a.sync(t)
			b.sync(t)
			if mode == "rebuild" {
				if err := a.eng.Client.Delete(t.Context(), a.eng.p(manifestFile), ""); err != nil {
					t.Fatal(err)
				}
				seq := b.eng.State.LastSeq
				if r := b.sync(t); len(r.Pushed) != 1 || b.eng.State.LastSeq <= seq {
					t.Fatalf("failed rebuild %+v", r)
				}
				return
			}
			a.src.del("profile/x")
			a.sync(t)
			if mode == "disabled" {
				b.eng.Wanted = func(string) bool { return false }
				b.sync(t)
				b.eng.Wanted = nil
			}
			now := time.Now().Add(61 * 24 * time.Hour)
			a.eng.Now = func() time.Time { return now }
			a.sync(t)
			if mode != "pruned" && !a.eng.Current().Entries["profile/x"].Deleted {
				t.Fatal("tombstone expired without acknowledgement")
			}
			if mode == "pruned" {
				if err := a.eng.UpdateManifest(t.Context(), func(m *Manifest) error { delete(m.Entries, "profile/x"); return nil }); err != nil {
					t.Fatal(err)
				}
			}
			if r := b.sync(t); len(r.Pushed) != 0 || b.src.get("profile/x") != "" {
				t.Fatalf("resurrected: %+v", r)
			}
		})
	}
}
