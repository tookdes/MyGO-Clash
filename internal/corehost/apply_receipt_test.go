package corehost

import (
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestApplyReceiptOnlyForLastCommittedID(t *testing.T) {
	h := new(host)
	get := func(id string) coreapi.Health {
		w := httptest.NewRecorder()
		h.health(w, httptest.NewRequest("GET", "/mygo/health?apply="+id, nil))
		var state coreapi.Health
		if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil || strings.Contains(w.Body.String(), "sensitive-yaml") {
			t.Fatal("invalid health response", err)
		}
		return state
	}
	h.recordApply("sensitive-yaml", &coreapi.ApplyResponse{ID: "one", MixedPort: 123, TunState: &coreapi.TunState{Device: "utun3"}})
	first := get("one")
	if first.Receipt == nil || first.Receipt.MixedPort != 123 || first.Receipt.ConfigHash != first.ConfigHash || !first.AppliedAt.Equal(first.Receipt.TunState.Revision.AppliedAt) || get("").Receipt != nil || get("two").Receipt != nil {
		t.Fatal("wrong receipt", first)
	}
	h.setStage("listeners")
	if get("one").Receipt != nil {
		t.Fatal("exposed the previous listener state mid-commit")
	}
	h.recordApply("sensitive-yaml", &coreapi.ApplyResponse{ID: "two"})
	if get("one").Receipt != nil || get("two").Receipt == nil {
		t.Fatal("identical YAML confused the two commits")
	}
}

func TestListenerPreflightAndPartialFailure(t *testing.T) {
	cfg := &config.Config{General: &config.General{}}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg.General.MixedPort = l.Addr().(*net.TCPAddr).Port
	if err := preflightListeners(t.Context(), cfg, &listener.Ports{}); err == nil || preflightStatus(err) != 409 || !strings.HasPrefix(err.Error(), "mixed TCP:") {
		t.Fatal("busy TCP port not classified as a temporary mixed conflict", err)
	}
	if err := preflightListeners(t.Context(), cfg, &listener.Ports{MixedPort: cfg.General.MixedPort}); err != nil {
		t.Fatal("tried to rebind live listener", err)
	}
	cfg.General.SocksPort = 8888
	if warnings := secondaryWarnings(cfg.General, &listener.Ports{}); len(warnings) != 1 || !strings.Contains(warnings[0], "SOCKS") {
		t.Fatal(warnings)
	}
	p, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := checkBind(t.Context(), "mixed", p.LocalAddr().String(), true); err == nil || preflightStatus(err) != 409 || !strings.HasPrefix(err.Error(), "mixed UDP:") {
		t.Fatal("busy UDP port not classified as a temporary mixed conflict", err)
	}
}

func TestInvalidGeneralPatchDoesNotChangeMode(t *testing.T) {
	before := tunnel.Mode()
	defer tunnel.SetMode(before)
	mode := "global"
	if before.String() == mode {
		mode = "direct"
	}
	w := httptest.NewRecorder()
	new(host).general(w, httptest.NewRequest("PATCH", "/mygo/general", strings.NewReader(`{"mode":"`+mode+`","logLevel":"invalid"}`)))
	if w.Code != 400 || tunnel.Mode() != before {
		t.Fatal("partially applied rejected patch", w.Code, tunnel.Mode())
	}
}
