package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/agent"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/diag"
)

func TestDiagnosticsExportUsesClosedFields(t *testing.T) {
	a := newDashTestApp(t)
	a.ready = make(chan struct{})
	close(a.ready)
	secrets := []string{"https://example.invalid/sub?token=SECRET_TOKEN", "LAN_USER_MARKER", "LAN_PASS_MARKER", `C:\Users\私有用户名\PrivateProfile`, "NodePassword42", "personal-adapter-name", "sensitive-wifi-name"}
	text := strings.Join(secrets, " ")
	_, _, err := a.settings.Update(func(st *config.Settings) {
		st.Agent.Enabled = true
		st.Agent.AllowChanges = false
		st.DNS.Config = text
		st.Clash.LANAuth.Username = secrets[1]
		st.Clash.LANAuth.Password = secrets[2]
		st.Tun.Device = secrets[5]
	})
	if err != nil {
		t.Fatal(err)
	}
	a.state = AppState{Ready: true, ProfileUID: text, ProfileName: text, ConfigError: text, SystemProxyError: text, Mode: text, MixedPort: 7897}
	a.state.Core.Status, a.state.Core.Mode, a.state.Core.Error, a.state.Core.CoreVersion = text, text, text, text
	a.state.Service.Error, a.state.Service.Version = text, text
	a.logs.record(coreapi.LogEvent{Type: text, Payload: text})
	a.logs.record(coreapi.LogEvent{Type: "error", Payload: text})
	a.prepareApplyRetry(&applyRecovery{bindID: "private-bind-ID"}, &coreapi.APIError{Status: 409, Message: text}, 7897)
	a.note(diag.ProxyFailed, fmt.Errorf("%s: %w", text, syscall.EADDRINUSE), 7897, 1)
	for _, token := range []string{"bad", "good"} {
		r := httptest.NewRequest(http.MethodPost, agent.CallPath, strings.NewReader(`{"method":"diagnostics"}`))
		r.Header.Set(agent.TokenHeader, token)
		w := httptest.NewRecorder()
		a.serveControl(w, r, "good")
		if token == "bad" {
			if w.Code != http.StatusUnauthorized {
				t.Fatal("read-only diagnostics must still authenticate")
			}
			continue
		}
		var resp agent.Response
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != http.StatusOK {
			t.Fatal("read-only diagnostics unavailable", err, w.Code)
		}
		ui, _ := json.Marshal(a.diagnosticReport())
		if string(ui) != string(resp.Result) {
			t.Fatal("different UI and ctl reports")
		}
		for _, secret := range append(secrets, "SECRET_TOKEN", "private-bind-ID", "私有用户名") {
			if strings.Contains(string(ui), secret) {
				t.Fatal("untrusted data in diagnostic report")
			}
		}
		for _, want := range []string{"APPLY_PORT_CONFLICT", "SYSPROXY_REPAIR_FAILED", "EADDRINUSE", `"httpStatus":409`, `"port":7897`, `"Errors":1`} {
			if !strings.Contains(string(ui), want) {
				t.Fatal("missing evidence", want)
			}
		}
	}
}

func TestDiagnosticsBusyLocksAreUnknown(t *testing.T) {
	a := newDashTestApp(t)
	a.ready = make(chan struct{})
	close(a.ready)
	a.applyMu.Lock()
	a.sysproxyMu.Lock()
	defer a.applyMu.Unlock()
	defer a.sysproxyMu.Unlock()
	got, err := ctlDiagnostics(context.Background(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := got.(diagnosticReport)
	if r.Recovery.Available || r.Ownership.Available {
		t.Fatal("busy evidence reported as zero")
	}
}
