package app

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/usage"
)

func TestOwnUsageSnapshotWire(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	open := func() *App { return &App{usage: usage.Open(path), syncer: &syncer{}} }
	a := open()
	data, modified := a.ownUsageSnapshot()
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
	if !bytes.Equal(data, a.ownUsageData()) || !bytes.Equal(data, open().ownUsageData()) {
		t.Fatal("unchanged envelope differed across calls or restart")
	}
}
