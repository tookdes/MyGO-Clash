package cloudsync

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeleteEditPolicies(t *testing.T) {
	for _, policy := range []string{"ask", KeepRemote, KeepLocal, "newest"} {
		t.Run(policy, func(t *testing.T) {
			s := newServer(t, true)
			a := newDevice(t, s, "a", "", policy)
			b := newDevice(t, s, "b", "", "ask")
			a.eng.Mergeable = func(string) bool { return true }
			a.src.set("removed-here", "base")
			a.src.set("removed-there", "base")
			a.sync(t)
			b.sync(t)
			a.src.del("removed-here")
			a.src.set("removed-there", "refresh")
			b.eng.Now = func() time.Time { return time.Now().Add(time.Minute) }
			b.src.del("removed-there")
			b.src.set("removed-here", "edit")
			b.sync(t)
			r := a.sync(t)
			m := a.eng.Current()
			switch policy {
			case "ask":
				if len(r.Conflicts) != 2 || len(r.Pushed)+len(r.Pulled) != 0 || a.src.get("removed-there") != "refresh" || !m.Entries["removed-there"].Deleted {
					t.Fatalf("silent resolution: %+v", r)
				}
			case KeepRemote:
				if len(r.Pulled) != 2 || a.src.get("removed-here") != "edit" || a.src.get("removed-there") != "" {
					t.Fatalf("did not keep remote: %+v", r)
				}
			case KeepLocal:
				if len(r.Pushed) != 2 || !m.Entries["removed-here"].Deleted || m.Entries["removed-there"].Deleted {
					t.Fatalf("did not keep local: %+v", r)
				}
			case "newest":
				if len(r.Conflicts) != 1 || !r.Conflicts[0].LocalDeleted || a.src.get("removed-there") != "" {
					t.Fatalf("undated local deletion should ask: %+v", r)
				}
			}
		})
	}
}

type failedMirror struct{ Source }

func (failedMirror) Apply(context.Context, map[string][]byte) error {
	return errors.New("mirror is busy")
}

func TestRemoveUsageMirror(t *testing.T) {
	for _, mode := range []string{"remove", "rotate", "remove-retry", "rotate-retry"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			s := newServer(t, true)
			a := withIdentity(newDevice(t, s, "a", "test password", KeepLocal))
			b := withIdentity(newDevice(t, s, "b", "test password", "ask"))
			const p = "usage/b"
			b.src.set(p, "mirror")
			b.src.set("other", "base")
			b.sync(t)
			a.sync(t)
			base := a.eng.State.Base["other"]
			if err := a.eng.RenameDevice(ctx, "b", ""); err != nil {
				t.Fatal(err)
			}
			if m, err := a.eng.Manifest(ctx); err != nil || m.Seq != a.eng.Current().Seq {
				t.Fatal("identical label rewrote manifest", err)
			}
			a.eng.Wanted = func(path string) bool { return path != p }
			retry := strings.HasSuffix(mode, "retry")
			if retry {
				a.eng.Source = failedMirror{a.src}
			}
			var err error
			if strings.HasPrefix(mode, "rotate") {
				_, err = a.eng.Rotate(ctx, "replacement password", []string{"b"}, []string{p})
			} else {
				err = a.eng.RemoveDevice(ctx, []string{"b"}, []string{p})
			}
			if retry {
				if err == nil || a.eng.State.Base[p].Deleted || a.src.get(p) != "mirror" {
					t.Fatalf("acknowledged failed removal: %v", err)
				}
				a.eng.Source = a.src
				a.sync(t)
			} else if err != nil {
				t.Fatal(err)
			}
			if !a.eng.State.Base[p].Deleted || a.src.get(p) != "" || !a.eng.State.Base["other"].Clock.Equal(base.Clock) || a.eng.State.Base["other"].Hash != a.eng.Keys.Hash([]byte("base")) {
				t.Fatal("mirror and baseline out of sync")
			}
			a.eng.Wanted = nil
			if r := a.sync(t); len(r.Conflicts)+len(r.Pushed) != 0 || !a.eng.Current().Entries[p].Deleted {
				t.Fatalf("stale mirror after re-enabling stats: %+v", r)
			}
		})
	}
}

func TestLeaseMissingErrorDate(t *testing.T) {
	for _, mode := range []string{"404", "all"} {
		t.Run(mode, func(t *testing.T) {
			s := newServer(t, false)
			a := newDevice(t, s, "a", "", "ask")
			stamp := time.Now().UTC().Truncate(time.Second).Add(-48 * time.Hour)
			var seen atomic.Bool
			interceptDAV(t, s, a, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
				if mode == "all" || !seen.Swap(true) {
					w.Header()["Date"] = nil
				} else {
					w.Header().Set("Date", stamp.Format(http.TimeFormat))
				}
				h.ServeHTTP(w, r)
			})
			l, err := a.eng.lock(t.Context())
			if mode == "all" {
				if err == nil {
					t.Fatal("lease without server time")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer l.release()
			if !l.expiry.Equal(stamp.Add(leaseWork + time.Minute)) {
				t.Fatal("lease used device time")
			}
		})
	}
}
