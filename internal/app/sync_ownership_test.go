package app

import (
	"context"
	"path"
	"reflect"
	"slices"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

func TestSyncPathOwnership(t *testing.T) {
	s := appSource{syncCats: map[string]bool{"settings": true, "dns": true, "tailscale": true, "profiles": true, "stats": true}}
	for _, p := range []string{pathSettings, pathDNS, pathTailscale, pathTSKey, pathOrder, itemPrefix + "a-b_1", itemPrefix + profiles.GlobalRules, usagePrefix + "a-b_1"} {
		if !s.wanted(p) {
			t.Errorf("missing supported path %q", p)
		}
	}
	for _, p := range []string{"", "future", pathLocalRouting, "settings/new", "dns/extra", "tailscale/new", "profiles", "profiles/new", "profiles/order/x", itemPrefix, itemPrefix + "a/b", itemPrefix + `a\b`, itemPrefix + "bad.uid", itemPrefix + "index", itemPrefix + "rules", itemPrefix + "CON", usagePrefix, usagePrefix + "a/b", usagePrefix + `a\b`, usagePrefix + "..", usagePrefix + "a:b", usagePrefix + "a\x00b"} {
		if s.wanted(p) {
			t.Errorf("claimed unsupported path %q", p)
		}
	}
}

func TestBootstrapOnlyIgnoresGlobalTimestamp(t *testing.T) {
	s := appSource{}
	g := itemFile{Meta: profiles.Profile{UID: profiles.GlobalRules, Type: profiles.TypeRules, Updated: 10}, Content: []byte("rules")}
	local := canonical(g)
	g.Meta.Updated++
	equivalent := func() bool {
		same, _ := s.inspectItem(itemPrefix+g.Meta.UID, local, canonical(g))
		return same
	}
	if !equivalent() {
		t.Fatal("identical template treated as a conflict")
	}
	g.Meta.Name = "edited"
	if equivalent() {
		t.Fatal("different metadata silently accepted")
	}
	g.Meta.Name, g.Content = "", []byte("edited")
	if equivalent() {
		t.Fatal("different rules silently accepted")
	}
}

type futureSyncSource struct {
	cloudsync.Source
	files map[string]cloudsync.Item
}

func (s futureSyncSource) Snapshot(context.Context) (map[string]cloudsync.Item, error) {
	return s.files, nil
}

func TestUnreadableFirstProfileDoesNotBlockKnownChanges(t *testing.T) {
	for _, fault := range []string{"missing", "opaque"} {
		t.Run(fault, func(t *testing.T) {
			a, _ := newSyncTestApp(t)
			peer, err := a.syncer.engine()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Client.CloseIdleConnections()
			const future = itemPrefix + "future"
			const clash = itemPrefix + "clash"
			spare := profiles.Profile{UID: "clash", Type: profiles.TypeLocal, Name: "clash"}
			files := map[string]cloudsync.Item{future: {Data: []byte("future binary envelope")}, pathOrder: {Data: canonical([]string{"future"})}, clash: {Data: canonical(itemFile{Meta: spare, Content: syncSubscription("remote")})}}
			if fault == "missing" {
				files[future] = cloudsync.Item{Data: canonical(itemFile{Meta: profiles.Profile{UID: "future", Type: "next"}, Content: []byte("remote")})}
			}
			peer.Source = futureSyncSource{Source: peer.Source, files: files}
			peer.State = &cloudsync.State{DeviceID: "future-device"}
			peer.Wanted, peer.InspectItem = nil, nil
			ctx := t.Context()
			if _, err := peer.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			m := peer.Current()
			object := path.Join(peer.Dir, "objects", m.Entries[future].Hash+".bin")
			var saved []byte
			if fault == "missing" {
				saved, _, err = peer.Client.GetLimited(ctx, object, 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				if err = peer.Client.Delete(ctx, object, ""); err != nil {
					t.Fatal(err)
				}
			}
			putPeerItem(t, a, spare, "mine")
			putPeerItem(t, a, profiles.Profile{UID: "known", Type: profiles.TypeLocal, Name: "known"}, "local")
			r, err := a.syncer.run(ctx)
			if err == nil || !slices.Contains(r.Pushed, itemPrefix+"known") || len(r.Conflicts) != 1 {
				t.Fatal("missing partial result", r, err)
			}
			s := a.syncer
			ev := s.state.History[len(s.state.History)-1]
			if ev.Error == "" || ev.Conflicts != 1 || len(ev.Pushed) == 0 || s.status.Report == nil || s.lastManifest.Entries[itemPrefix+"known"].Hash == "" || s.failures != 1 || len(s.names) < 2 {
				t.Fatal("committed changes missing from partial sync status", ev)
			}
			if !r.Partial || !s.status.Pending || !newSyncConflicts(nil, r.Conflicts) {
				t.Fatal("missing retry or conflict notice", r)
			}
			retry, err := s.run(ctx)
			if err == nil || !retry.Partial || len(retry.Pushed) != 0 || len(retry.Conflicts) != 1 || newSyncConflicts(r.Conflicts, retry.Conflicts) || s.failures != 2 {
				t.Fatal("retry lost backoff or re-announced conflict", retry, err)
			}
			for _, p := range []string{future, pathOrder} {
				if _, ok := a.syncer.state.Base[p]; ok {
					t.Fatal("claimed unreadable data", p)
				}
			}
			now, err := peer.Manifest(ctx)
			if err != nil || now.Entries[future].Hash != m.Entries[future].Hash || now.Entries[pathOrder].Hash != m.Entries[pathOrder].Hash || now.Entries[itemPrefix+"known"].Hash == "" {
				t.Fatal("changed unowned data or blocked independent upload", err)
			}
			if fault == "missing" {
				if _, err := peer.Client.Put(ctx, object, saved, webdav.Condition{IfNoneMatch: true}); err != nil {
					t.Fatal(err)
				}
				syncPeer(t, a)
				if a.syncer.state.IgnoredProfiles[future].Kind != "next" {
					t.Fatal("failed to reinspect repaired hash")
				}
			}
		})
	}
}

func TestUnknownSyncEntriesSurviveRestartAndKnownEdits(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "new", true: "legacy-base"}[legacy], func(t *testing.T) {
			a, dav := newSyncTestApp(t)
			peer, err := a.syncer.engine()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Client.CloseIdleConnections()
			const future = itemPrefix + "future"
			files := map[string]cloudsync.Item{
				"new/data":             {Data: []byte("unknown")},
				"profiles/v2":          {Data: []byte("unknown profile path")},
				itemPrefix + "bad/uid": {Data: []byte("nested")},
				future:                 {Data: canonical(itemFile{Meta: profiles.Profile{UID: "future", Type: "future-kind"}, Content: []byte("untouched")})},
				pathOrder:              {Data: canonical([]string{"future"})},
			}
			peer.Source = futureSyncSource{Source: peer.Source, files: files}
			peer.State = &cloudsync.State{DeviceID: "future-device"}
			peer.Wanted, peer.InspectItem = nil, nil
			if _, err := peer.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			original := peer.Current()
			if legacy {
				state := cloneState(a.syncer.state)
				state.Base, state.KeyID = original.Entries, peer.Keys.ID
				state.BaseData = map[string][]byte{future: files[future].Data}
				if err := a.syncer.commitLocked(state); err != nil {
					t.Fatal(err)
				}
			}
			var gets int64
			for i := range 3 {
				a.syncer = newSyncer(a)
				if i == 1 {
					p := profiles.Profile{UID: "known", Type: profiles.TypeLocal, Name: "known"}
					if err := a.profiles.UpsertItem(&p, p.UID, []byte("known data")); err != nil {
						t.Fatal(err)
					}
				}
				r, err := a.syncer.run(t.Context())
				if err != nil || len(r.Conflicts) != 0 || i == 1 && !slices.Contains(r.Pushed, itemPrefix+"known") {
					t.Fatalf("sync %d: %+v, %v", i, r, err)
				}
				if i == 0 {
					gets = dav.objectGets.Load()
				}
				if dav.objectGets.Load() != gets || a.syncer.state.IgnoredProfiles[future].Hash != original.Entries[future].Hash {
					t.Fatalf("unsupported item fetched again after restart: %d -> %d", gets, dav.objectGets.Load())
				}
				m, err := peer.Manifest(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				for p, en := range original.Entries {
					_, tracked := a.syncer.state.Base[p]
					if !reflect.DeepEqual(en, m.Entries[p]) || tracked != legacy || slices.Contains(r.Pulled, p) || slices.Contains(r.Pushed, p) {
						t.Fatalf("sync %d claimed or changed %q: %+v", i, p, r)
					}
				}
			}
			conditional := dav.conditionalGets.Load()
			if _, err := a.syncer.run(t.Context()); err != nil || dav.objectGets.Load() != gets || dav.conditionalGets.Load() == conditional {
				t.Fatal("ignored entry prevents idle sync", err)
			}
			delete(files, pathOrder)
			files[future] = cloudsync.Item{Data: canonical(itemFile{Meta: profiles.Profile{UID: "future", Type: profiles.TypeLocal, Name: "supported now"}, Content: []byte("proxies: []")})}
			if _, err := peer.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := a.syncer.run(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got, err := a.profiles.Get("future"); err != nil || got.Name != "supported now" || len(a.syncer.state.IgnoredProfiles) != 0 {
				t.Fatal("changed hash kept stale unsupported marker", err)
			}
		})
	}
}
