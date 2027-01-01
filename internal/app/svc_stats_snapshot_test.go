package app

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/usage"
)

func requireOwnUsage(t *testing.T, a *App) []byte {
	t.Helper()
	data, _, err := a.ownUsageSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestOwnUsageSnapshotWire(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	open := func() *App { return &App{usage: usage.Open(path), syncer: &syncer{}} }
	a := open()
	data, modified, err := a.ownUsageSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	var r remoteStats
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	if r.Name != a.syncer.deviceName() || r.OS != currentOS() || modified.IsZero() || !r.Updated.Equal(modified) {
		t.Fatalf("unexpected stats metadata: %+v, modified %v", r, modified)
	}
	if _, err := usage.ParseCompact(r.Usage); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, requireOwnUsage(t, a)) || !bytes.Equal(data, requireOwnUsage(t, open())) {
		t.Fatal("unchanged envelope differed across calls or restart")
	}
}
