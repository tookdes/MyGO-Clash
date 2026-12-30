package corehost

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/metacubex/http/httptest"
	C "github.com/metacubex/mihomo/constant"
	R "github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/rules/wrapper"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestRuleChangesBoundToDisplayedConfiguration(t *testing.T) {
	prev := tunnel.Rules()
	defer tunnel.UpdateRules(prev, nil, nil)
	makeRule := func(domain string) C.RuleWrapper {
		r, err := R.ParseRule("DOMAIN", domain, "DIRECT", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return wrapper.NewRuleWrapper(r)
	}
	first := makeRule("first.example")
	tunnel.UpdateRules([]C.Rule{first}, nil, nil)
	h := &host{hash: "hash1", appliedAt: time.Now()}
	req := coreapi.RuleChange{Revision: coreapi.RuleRevision{ConfigHash: h.hash, AppliedAt: h.appliedAt}, Disabled: map[int]bool{0: true}}
	post := func(want int) {
		t.Helper()
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.rulesDisable(w, httptest.NewRequest("POST", coreapi.PathRulesDisable, bytes.NewReader(body)))
		if w.Code != want {
			t.Fatalf("%d, want %d: %s", w.Code, want, w.Body)
		}
	}
	h.applyMu.Lock()
	post(409)
	h.applyMu.Unlock()
	if first.IsDisabled() {
		t.Fatal("modified while applying")
	}
	req.Disabled[12] = true
	post(400)
	delete(req.Disabled, 12)
	if first.IsDisabled() {
		t.Fatal("partially applied invalid edit")
	}
	post(204)
	if !first.IsDisabled() {
		t.Fatal("not disabled")
	}
	second := makeRule("second.example")
	tunnel.UpdateRules([]C.Rule{second}, nil, nil)
	h.hash = "hash2"
	post(409)
	req.Revision.ConfigHash = h.hash
	h.appliedAt = h.appliedAt.Add(time.Second)
	post(409)
	if second.IsDisabled() {
		t.Fatal("old index changed new rules")
	}
	req.Revision.AppliedAt = h.appliedAt
	post(204)
	req.Disabled[0] = false
	post(204)
	if second.IsDisabled() {
		t.Fatal("not restored")
	}
}
