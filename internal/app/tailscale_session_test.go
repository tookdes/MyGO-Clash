package app

import (
	"os"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/paths"
	"github.com/mygo-clash/mygo-clash/internal/secure"
)

func TestTailscaleSealedSessionOrder(t *testing.T) {
	sealer, err := secure.NewSealer(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{dirs: paths.Dirs{Data: t.TempDir()}, sealer: sealer}
	m := newTailscaleManager(a)
	commit := func(session *tailnetSession, version uint64, id, key string) {
		t.Helper()
		m.stateMu.Lock()
		defer m.stateMu.Unlock()
		if err := m.commitStateLocked(session, coreapi.TailscaleState{NodeID: id, Version: version, State: map[string][]byte{"id": []byte(key)}}); err != nil {
			t.Fatal(err)
		}
	}
	old := &tailnetSession{id: "home"}
	m.session = old
	commit(old, 999, "home", "previous core")
	cur := &tailnetSession{id: "home", control: "https://control.example"}
	m.session = cur
	commit(cur, 2, "home", "new")
	commit(cur, 1, "home", "late")
	commit(cur, 3, "", "off")
	commit(cur, 4, "elsewhere", "other")
	commit(old, 1000, "home", "obsolete")
	for _, manager := range []*tailscaleManager{m, newTailscaleManager(a)} {
		s := manager.stateFor("home")
		if s.Version != 2 || string(s.State["id"]) != "new" {
			t.Fatal("retired, unidentified or stale snapshot won")
		}
		st := config.Defaults()
		st.Tailscale.Mode, st.Tailscale.Active = "embedded", "home"
		st.Tailscale.Profiles = []config.TailscaleProfile{{ID: "home", Hostname: "node", Control: cur.control}}
		if got := manager.coreConfig(st); string(got.State["id"]) != "new" {
			t.Fatal("correct control lost its state")
		}
		st.Tailscale.Profiles[0].Control = "https://other.example"
		if got := manager.coreConfig(st); len(got.State) != 0 {
			t.Fatal("identity crossed control servers")
		}
	}
	if err := m.forgetState("home"); err != nil {
		t.Fatal(err)
	}
	commit(cur, 1001, "home", "forgotten")
	if _, err := os.Stat(m.statePath("home")); !os.IsNotExist(err) || len(m.stateFor("home").State) != 0 {
		t.Fatalf("late write resurrected forgotten identity: %v", err)
	}
}

func TestTailscaleStatusSuffixes(t *testing.T) {
	for _, mode := range []string{"system", "embedded"} {
		st := config.Defaults()
		st.Tailscale.Mode, st.Tailscale.Coexist = mode, true
		m := &tailscaleManager{status: coreapi.TailscaleStatus{Source: mode, BackendState: "Running"}}
		baseline := routing(st, m.status)
		for _, bad := range []string{"co.uk", "com", "*.ts.net", "one..example", "bad,REJECT.ts.net"} {
			m.status.MagicDNSSuffix = bad
			if got := m.tailnet(st); got == nil || len(got.Suffixes) != 0 || routing(st, m.status) != baseline {
				t.Errorf("%s accepted %q", mode, bad)
			}
		}
		m.status.MagicDNSSuffix = "Lab.Example."
		if got := m.tailnet(st); len(got.Suffixes) != 1 || got.Suffixes[0] != "lab.example" {
			t.Fatalf("%s lost valid suffix", mode)
		}
	}
}
