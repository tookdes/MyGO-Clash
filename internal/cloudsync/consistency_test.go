package cloudsync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

func weakResponse(w http.ResponseWriter, r *http.Request, h http.Handler) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	for key, values := range rec.Header() {
		w.Header()[key] = values
	}
	if tag := w.Header().Get("ETag"); tag != "" {
		w.Header().Set("ETag", "W/"+tag)
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

func TestManifestRaceClockSkew(t *testing.T) {
	for _, mode := range []string{"strong", "weak", "none"} {
		t.Run(mode, func(t *testing.T) {
			s := newServer(t, mode != "none")
			a := newDevice(t, s, "a", "", "ask")
			b := newDevice(t, s, "b", "", "ask")
			a.src.set("shared", "base")
			a.sync(t)
			b.sync(t)
			a.src.set("profiles/item/a", "a")
			b.src.set("profiles/item/b", "b")
			b.eng.Now = func() time.Time { return time.Now().Add(65 * time.Second) }
			if mode == "weak" {
				interceptDAV(t, s, b, weakResponse)
			}
			var inserted atomic.Bool
			interceptDAV(t, s, a, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
				if r.Method == "PUT" && strings.HasSuffix(r.URL.Path, manifestFile) && inserted.CompareAndSwap(false, true) {
					ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
					defer cancel()
					_, err := b.eng.Sync(ctx)
					if (err == nil) != (mode == "strong") {
						t.Errorf("interleaved writer: %v", err)
					}
				}
				if mode == "weak" {
					weakResponse(w, r, h)
				} else {
					h.ServeHTTP(w, r)
				}
			})
			a.sync(t)
			b.sync(t)
			a.sync(t)
			for _, d := range []*device{a, b} {
				if !inserted.Load() || d.src.get("profiles/item/a") != "a" || d.src.get("profiles/item/b") != "b" || d.src.get("shared") != "base" {
					t.Fatalf("lost a concurrent creation on %s", d.eng.DeviceName)
				}
			}
		})
	}
}

type countingCopies struct {
	*memSource
	n int
}

func (s *countingCopies) KeepBoth(_ context.Context, p string, data []byte, _ string) (string, error) {
	s.n++
	cp := fmt.Sprintf("%s-copy-%d", p, s.n)
	s.set(cp, string(data))
	return cp, nil
}

func TestKeepBothRetryDoesNotLoseOrMultiplyCopies(t *testing.T) {
	for _, fault := range []string{"download", "object-put", "manifest-put", "precondition", "lost-reply"} {
		t.Run(fault, func(t *testing.T) {
			s := newServer(t, true)
			a := newDevice(t, s, "a", "", "ask")
			b := newDevice(t, s, "b", "", "ask")
			copies := &countingCopies{memSource: b.src}
			b.eng.Source = copies
			a.src.set("p", "base")
			a.sync(t)
			b.sync(t)
			a.src.set("p", "theirs")
			a.sync(t)
			b.src.set("p", "mine")
			b.sync(t)
			if err := b.eng.State.Resolve("p", KeepBoth); err != nil {
				t.Fatal(err)
			}
			var failed atomic.Bool
			interceptDAV(t, s, b, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
				object := strings.Contains(r.URL.Path, "/objects/")
				inject := object && ((fault == "download" && r.Method == "GET") || (fault == "object-put" && r.Method == "PUT"))
				if fault != "download" && fault != "object-put" {
					inject = r.Method == "PUT" && strings.HasSuffix(r.URL.Path, manifestFile)
				}
				if inject && failed.CompareAndSwap(false, true) {
					if fault == "lost-reply" {
						h.ServeHTTP(httptest.NewRecorder(), r)
					}
					if fault == "precondition" {
						w.WriteHeader(412)
					} else {
						w.WriteHeader(503)
					}
					return
				}
				h.ServeHTTP(w, r)
			})
			_, err := b.eng.Sync(t.Context())
			if !failed.Load() || (err == nil) != (fault == "precondition") {
				t.Fatalf("fault not exercised: %v", err)
			}
			if err != nil {
				if b.eng.State.Resolutions["p"] != KeepBoth || len(b.eng.State.Conflicts) != 1 {
					t.Fatal("failed plan consumed the decision")
				}
				m, err := a.eng.Manifest(t.Context())
				if err != nil || (m.Entries["p"].Hash != a.eng.Keys.Hash([]byte("theirs")) && m.Entries["p-copy-1"].Hash != a.eng.Keys.Hash([]byte("theirs"))) {
					t.Fatal("remote version no longer reachable", err)
				}
				data, _ := json.Marshal(b.eng.State)
				b.eng.State, b.eng.Cache = &State{}, ManifestCache{}
				if err := json.Unmarshal(data, b.eng.State); err != nil {
					t.Fatal(err)
				}
			}
			b.sync(t)
			a.sync(t)
			if copies.n != 1 || len(b.eng.State.Resolutions)+len(b.eng.State.Conflicts) != 0 {
				t.Fatalf("copies=%d decisions=%v conflicts=%v", copies.n, b.eng.State.Resolutions, b.eng.State.Conflicts)
			}
			for _, d := range []*device{a, b} {
				if d.src.get("p") != "mine" || d.src.get("p-copy-1") != "theirs" || len(d.src.files) != 2 {
					t.Fatal("did not preserve both versions")
				}
			}
		})
	}
}

func TestPendingRotationMissingManifest(t *testing.T) {
	ctx := t.Context()
	s := newServer(t, true)
	a := withIdentity(newDevice(t, s, "a", "old password", "ask"))
	fresh := newDevice(t, s, "fresh", "old password", "ask")
	a.src.set("p", "original")
	a.sync(t)
	e := a.eng
	var puts atomic.Int32
	interceptDAV(t, s, a, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
		if r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "vault.json") && puts.Add(1) == 2 {
			w.WriteHeader(503)
			return
		}
		h.ServeHTTP(w, r)
	})
	if _, err := e.Rotate(ctx, "new password", nil, nil); err == nil {
		t.Fatal("expected interrupted promotion")
	}
	pending, _, err := e.Client.Get(ctx, e.p("vault.json"))
	if err != nil || !bytes.Contains(pending, []byte("pendingRotation")) {
		t.Fatal("missing staged record", err)
	}
	committed, _, err := e.Client.Get(ctx, e.p(manifestFile))
	if err != nil || e.Client.Delete(ctx, e.p(manifestFile), "") != nil {
		t.Fatal("failed to simulate manifest loss", err)
	}
	if _, _, err := OpenVault(ctx, e.Client, e.Dir, "old password", true, false); err == nil || errors.Is(err, ErrNoVault) {
		t.Fatal("opened or recreated an ambiguous vault")
	}
	for _, d := range []*device{a, fresh} {
		if _, err := d.eng.Sync(ctx); err == nil {
			t.Fatal("rebuilt pending manifest under old key")
		}
	}
	got, _, err := e.Client.Get(ctx, e.p("vault.json"))
	if err != nil || !bytes.Equal(got, pending) {
		t.Fatal("changed pending envelope", err)
	}
	if _, _, err := e.Client.Get(ctx, e.p(manifestFile)); !errors.Is(err, webdav.ErrNotFound) {
		t.Fatal("unexpected manifest", err)
	}
	if _, err := e.Client.Put(ctx, e.p(manifestFile), []byte("unrelated"), webdav.Condition{IfNoneMatch: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadVault(ctx, e.Client, e.Dir); err == nil {
		t.Fatal("unrelated manifest rolled back the pending rotation")
	}
	if _, err := e.Client.Put(ctx, e.p(manifestFile), committed, webdav.Condition{}); err != nil {
		t.Fatal(err)
	}
	oldID := e.Keys.ID
	a.sync(t)
	if e.Keys.ID == oldID || a.src.get("p") != "original" {
		t.Fatal("failed to recover the exact commit")
	}
}

func TestNoDowngradeOrUnverifiedAdoption(t *testing.T) {
	ctx := t.Context()
	s := newServer(t, true)
	a := withIdentity(newDevice(t, s, "a", "old password", "ask"))
	a.src.set("p", "original")
	a.sync(t)
	e := a.eng
	original := e.Keys
	if err := e.Client.Delete(ctx, e.p(manifestFile), ""); err != nil {
		t.Fatal(err)
	}
	plain, _ := NewPlainVault()
	other, keys, err := NewVault("other password")
	if err != nil {
		t.Fatal(err)
	}
	member, err := SealTo(e.Identity.Public(), keys.data)
	if err != nil {
		t.Fatal(err)
	}
	other.Members = map[string][]byte{"a": member}
	e.OnKeys = func(*Keys) error { t.Fatal("saved unverified keys"); return nil }
	for _, meta := range []VaultMeta{plain, other} {
		data, _ := json.Marshal(meta)
		if _, err := e.Client.Put(ctx, e.p("vault.json"), data, webdav.Condition{}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Sync(ctx); err == nil || e.Keys != original {
			t.Fatal("adopted unverified keys")
		}
		if _, err := e.Rejoin(ctx, "other password"); err == nil || e.Keys != original {
			t.Fatal("rejoined without a verified manifest")
		}
	}
}

func TestManifestForkAndUnexplainedAbsence(t *testing.T) {
	for _, mode := range []string{"fork", "missing", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			d := newDevice(t, newServer(t, true), "a", "", "remote")
			d.src.set("p", "created")
			d.sync(t)
			e := d.eng
			m := e.Current().clone()
			if mode == "fork" {
				// Same sequence, writer and timestamp but a different commit.
				m.Entries["p"] = Entry{Deleted: true, Clock: m.Entries["p"].Clock.Inc("b")}
			} else {
				delete(m.Entries, "p")
				if mode == "missing" {
					m.Seq++
				} else {
					e.State.LastDigest = "" // before the digest checkpoint existed
				}
			}
			body, err := e.Keys.SealJSON(m, "manifest")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.Client.Put(ctx, e.p(manifestFile), body, webdav.Condition{}); err != nil {
				t.Fatal(err)
			}
			e.Cache = ManifestCache{}
			if _, err := e.Sync(ctx); err == nil || d.src.get("p") != "created" {
				t.Fatal("accepted ambiguous deletion")
			}
			if mode == "fork" && e.RenameDevice(ctx, "a", "new") == nil {
				t.Fatal("management advanced an unverified branch")
			}
		})
	}
}

type failApply struct{ *memSource }

func (s failApply) Apply(context.Context, map[string][]byte) error { return errors.New("disk full") }

func TestResolutionWaitsForApplyAndBindsToRevision(t *testing.T) {
	for _, changed := range []bool{false, true} {
		s := newServer(t, true)
		a := newDevice(t, s, "a", "", "ask")
		b := newDevice(t, s, "b", "", "ask")
		a.src.set("p", "base")
		a.sync(t)
		b.sync(t)
		a.src.set("p", "theirs")
		a.sync(t)
		b.src.set("p", "mine")
		b.sync(t)
		if err := b.eng.State.Resolve("p", KeepRemote); err != nil {
			t.Fatal(err)
		}
		b.eng.Source = failApply{b.src}
		if _, err := b.eng.Sync(t.Context()); err == nil || b.eng.State.Resolutions["p"] != KeepRemote || len(b.eng.State.Conflicts) != 1 {
			t.Fatal("lost decision on apply failure")
		}
		b.eng.Source = b.src
		if changed {
			a.src.set("p", "newer")
			a.sync(t)
		}
		r := b.sync(t)
		if len(b.eng.State.Resolutions) != 0 || (changed && (len(r.Conflicts) != 1 || b.src.get("p") != "mine")) || (!changed && b.src.get("p") != "theirs") {
			t.Fatal("decision applied to wrong revision", r)
		}
	}
}

func TestLeaseUsesServerClockAndChecksOwnership(t *testing.T) {
	ctx := t.Context()
	s := newServer(t, false)
	d := newDevice(t, s, "a", "", "ask")
	e := d.eng
	e.Now = func() time.Time { return time.Now().Add(-48 * time.Hour) }
	l, err := e.lock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, ok := l.ctx.Deadline()
	if !ok || time.Until(deadline) > 5*time.Minute || l.expiry.Sub(deadline) < 58*time.Second {
		t.Fatalf("lease expires %v; operation deadline %v", l.expiry, deadline)
	}
	other, _ := json.Marshal(lease{Token: "other", Device: "b", Expires: time.Now().Add(time.Hour)})
	if _, err := e.Client.Put(ctx, l.path, other, webdav.Condition{}); err != nil {
		t.Fatal(err)
	}
	if l.check() == nil {
		t.Fatal("lost lease remained valid")
	}
	l.release()
	if got, _, err := e.Client.Get(ctx, l.path); err != nil || !bytes.Equal(got, other) {
		t.Fatal("released another writer's lease", err)
	}
}

func TestGCDoesNotDeleteReusedObject(t *testing.T) {
	ctx := t.Context()
	s := newServer(t, true)
	a := newDevice(t, s, "a", "", "ask")
	b := newDevice(t, s, "b", "", "ask")
	a.src.set("shared", "base")
	a.sync(t)
	b.sync(t)
	a.sync(t)
	hash := a.eng.Keys.Hash([]byte("old"))
	if err := a.eng.upload(ctx, hash, []byte("old")); err != nil {
		t.Fatal(err)
	}
	a.eng.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	a.eng.maybeGC(ctx, a.eng.Current())
	if _, _, err := a.eng.Client.Get(ctx, a.eng.p("objects", hash+".bin")); err != nil {
		t.Fatal("device skew collected a new object", err)
	}
	b.src.set("reused", "old")
	var inserted atomic.Bool
	interceptDAV(t, s, a, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
		w.Header().Set("Date", a.eng.now().UTC().Format(http.TimeFormat))
		if r.Method == "DELETE" && strings.HasSuffix(r.URL.Path, hash+".bin") && inserted.CompareAndSwap(false, true) {
			if _, err := b.eng.Sync(r.Context()); err == nil {
				t.Error("orphan was published during GC")
			}
		}
		h.ServeHTTP(w, r)
	})
	a.eng.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	a.eng.maybeGC(ctx, a.eng.Current())
	b.sync(t)
	a.sync(t)
	if !inserted.Load() || a.src.get("reused") != "old" {
		t.Fatal("missing reused object after retry")
	}
}
