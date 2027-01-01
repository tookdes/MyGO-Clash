package cloudsync

import (
	"bytes"
	"encoding/json"
	"testing"
)

// These fixtures represent two different UIDs of one subscription. The app
// tests cover URL equality and ranking; here we force a known survivor.
func dedupPeers(t *testing.T) (*device, *device) {
	t.Helper()
	s := newServer(t, true)
	a, b := newDevice(t, s, "a", "", "ask"), newDevice(t, s, "b", "", "ask")
	b.eng.InspectItem = func(string, []byte, []byte) (bool, string) { return false, "" }
	b.eng.Mergeable = func(string) bool { return true }
	b.eng.Duplicates = func(live map[string][]byte) (map[string]string, error) {
		if live[duplicatePath] != nil && live[survivorPath] != nil {
			return map[string]string{duplicatePath: survivorPath}, nil
		}
		return nil, nil
	}
	return a, b
}

const duplicatePath = "profiles/item/old"
const survivorPath = "profiles/item/new"

func TestDedupAfterInterruptedApply(t *testing.T) {
	for _, tc := range []string{"local-only", "published", "process-exit", "edit-after-failure", "survivor-removed"} {
		t.Run(tc, func(t *testing.T) {
			a, b := dedupPeers(t)
			if tc != "local-only" {
				a.src.set(duplicatePath, `"base"`)
				a.sync(t)
				b.sync(t)
			}
			a.src.set(survivorPath, `"winner"`)
			a.sync(t)
			b.src.set(duplicatePath, `"mine"`)
			state, _ := json.Marshal(b.eng.State)
			b.eng.Source = failApply{b.src}
			if _, err := b.eng.Sync(t.Context()); err == nil {
				t.Fatal("missing local failure")
			}
			m, err := a.eng.Manifest(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			loser, exists := m.Entries[duplicatePath]
			if tc == "local-only" && exists {
				t.Error("published a deletion of an unseen UID")
			}
			if tc != "local-only" && (!exists || !loser.Deleted) {
				t.Fatal("did not commit duplicate deletion")
			}
			if tc != "process-exit" {
				state, _ = json.Marshal(b.eng.State)
			}
			b.eng.State = &State{}
			if err := json.Unmarshal(state, b.eng.State); err != nil {
				t.Fatal(err)
			}
			b.eng.Source = b.src
			b.eng.Cache = ManifestCache{}
			if tc == "edit-after-failure" {
				b.src.set(duplicatePath, `"later"`)
			}
			if tc == "survivor-removed" {
				a.src.del(survivorPath)
				a.sync(t)
			}
			r := b.sync(t)
			if tc == "edit-after-failure" || tc == "survivor-removed" {
				if b.src.get(duplicatePath) == "" || len(r.Conflicts) != 1 {
					t.Fatal("unproven cleanup lost local data", r)
				}
				return
			}
			if len(r.Conflicts) > 0 || b.src.get(duplicatePath) != "" || b.src.get(survivorPath) != `"winner"` {
				t.Fatal("did not finish committed dedup", r)
			}
			if r := b.sync(t); len(r.Conflicts)+len(r.Pushed)+len(r.Pulled) != 0 {
				t.Fatal("dedup replayed", r)
			}
		})
	}
}

func TestResolvedDuplicateConvergesInSameRound(t *testing.T) {
	for _, choice := range []string{KeepLocal, KeepRemote} {
		t.Run(choice, func(t *testing.T) {
			a, b := dedupPeers(t)
			a.src.set(duplicatePath, `"remote"`)
			a.src.set(survivorPath, `"winner"`)
			a.sync(t)
			b.src.set(duplicatePath, `"mine"`)
			r := b.sync(t)
			if len(r.Conflicts) != 1 {
				t.Fatal(r)
			}
			if err := b.eng.State.Resolve(duplicatePath, choice); err != nil {
				t.Fatal(err)
			}
			r = b.sync(t)
			if len(r.Conflicts) > 0 || b.src.get(duplicatePath) != "" || !b.eng.Current().Entries[duplicatePath].Deleted || !bytes.Equal(b.eng.State.BaseData[survivorPath], []byte(`"winner"`)) {
				t.Fatal("settled choice left duplicate", r)
			}
		})
	}
}
