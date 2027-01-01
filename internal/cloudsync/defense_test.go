package cloudsync

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

func TestGCRequiresKnownOldFile(t *testing.T) {
	now := time.Now()
	info := webdav.Info{Name: strings.Repeat("a", 64) + ".bin"}
	for _, ts := range []time.Time{{}, time.Unix(0, 0), now.Add(time.Hour), now.Add(-23 * time.Hour)} {
		info.ModTime = ts
		if gcCandidate(info, now) {
			t.Errorf("accepted timestamp %v", ts)
		}
	}
	info.ModTime = now.Add(-48 * time.Hour)
	info.IsDir = true
	if gcCandidate(info, now) {
		t.Fatal("accepted directory")
	}
}

func TestGCRechecksManifestAndNames(t *testing.T) {
	for _, mode := range []string{"stable", "changed", "missing", "same-revision-reference"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			s := newServer(t, true)
			d := newDevice(t, s, "a", "", "ask")
			d.src.set("live", "keep")
			d.sync(t)
			e := d.eng
			m := e.Current()
			hash := e.Keys.Hash([]byte("old"))
			name := hash + ".bin"
			for _, n := range []string{name, "notes.bin", strings.ToUpper(hash) + ".bin", hash + ".bak"} {
				if _, err := e.Client.Put(ctx, e.p("objects", n), []byte("old"), webdav.Condition{}); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "changed":
				if err := e.RenameDevice(ctx, "a", "renamed"); err != nil {
					t.Fatal(err)
				}
			case "missing":
				if err := e.Client.Delete(ctx, e.p(manifestFile), ""); err != nil {
					t.Fatal(err)
				}
			case "same-revision-reference":
				next := m.clone()
				next.Entries["new"] = Entry{Hash: hash, Size: 3}
				data, err := e.Keys.SealJSON(next, "manifest")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := e.Client.Put(ctx, e.p(manifestFile), data, webdav.Condition{}); err != nil {
					t.Fatal(err)
				}
			}
			e.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
			// Age the objects on the server, not just the collecting device.
			interceptDAV(t, s, d, func(w http.ResponseWriter, r *http.Request, h http.Handler) {
				w.Header().Set("Date", e.now().UTC().Format(http.TimeFormat))
				h.ServeHTTP(w, r)
			})
			e.maybeGC(ctx, m)
			for _, n := range []string{name, "notes.bin", strings.ToUpper(hash) + ".bin", hash + ".bak", m.Entries["live"].Hash + ".bin"} {
				_, _, err := e.Client.Get(ctx, e.p("objects", n))
				if mode == "stable" && n == name {
					if err != webdav.ErrNotFound {
						t.Errorf("orphan remains: %v", err)
					}
				} else if err != nil {
					t.Errorf("lost %s: %v", n, err)
				}
			}
		})
	}
}

func TestDownloadValidatesReferenceAndSize(t *testing.T) {
	d := newDevice(t, newServer(t, true), "a", "", "ask")
	e := d.eng
	data := []byte("hello")
	h := e.Keys.Hash(data)
	if err := e.upload(t.Context(), h, data); err != nil {
		t.Fatal(err)
	}
	before, _, _ := e.Client.Traffic()
	for _, en := range []Entry{{Hash: "../manifest"}, {Hash: strings.ToUpper(h)}, {Hash: h, Size: -1}, {Hash: h, Size: maxPlain + 1}, {Hash: h, Deleted: true}} {
		if _, err := e.download(t.Context(), en); err == nil {
			t.Errorf("accepted %+v", en)
		}
	}
	if after, _, _ := e.Client.Traffic(); after != before {
		t.Fatal("requested invalid reference")
	}
	for _, size := range []int{0, 4, 6} {
		if _, err := e.download(t.Context(), Entry{Hash: h, Size: size}); err == nil {
			t.Errorf("accepted size %d", size)
		}
	}
}

func TestSyncRejectsOlderManifest(t *testing.T) {
	ctx := t.Context()
	d := newDevice(t, newServer(t, true), "a", "", "remote")
	e := d.eng
	d.src.set("p", "old")
	d.sync(t)
	old, _, err := e.Client.Get(ctx, e.p(manifestFile))
	if err != nil {
		t.Fatal(err)
	}
	d.src.set("p", "new")
	d.sync(t)
	if _, err := e.Client.Put(ctx, e.p(manifestFile), old, webdav.Condition{}); err != nil {
		t.Fatal(err)
	}
	e.Cache = ManifestCache{}
	if _, err := e.Sync(ctx); err == nil || d.src.get("p") != "new" {
		t.Fatal("older manifest applied")
	}
}

func TestRejectExcessiveWork(t *testing.T) {
	for _, field := range []string{"memory", "time", "threads", "salt"} {
		k := DefaultKDF()
		switch field {
		case "memory":
			k.Memory = 257 * 1024
		case "time":
			k.Time = 11
		case "threads":
			k.Threads = 17
		case "salt":
			k.Salt = make([]byte, 1025)
		}
		if _, err := k.derive("test"); err == nil {
			t.Errorf("accepted excessive %s", field)
		}
	}
}
