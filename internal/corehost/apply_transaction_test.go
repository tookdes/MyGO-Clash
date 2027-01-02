package corehost

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/metacubex/http/httptest"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestApplyGateClaimAbortAndCommit(t *testing.T) {
	h := &host{life: t.Context(), gate: "initial"}
	h.recordApply("previous", &coreapi.ApplyResponse{ID: "live"})
	get := func(id string) coreapi.Health {
		t.Helper()
		w := httptest.NewRecorder()
		h.health(w, httptest.NewRequest("GET", coreapi.PathHealth+"?apply="+id, nil))
		var v coreapi.Health
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || strings.Contains(w.Body.String(), "private-input") {
			t.Fatal("invalid or leaking status", err)
		}
		return v
	}
	before := get("live")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := httptest.NewRecorder()
	h.apply(w, httptest.NewRequest("POST", coreapi.PathApply, strings.NewReader(`{"gate":"initial","id":"aborted","config":"private-input"}`)).WithContext(ctx))
	var body coreapi.ErrorBody
	if w.Code != 408 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.RejectedID != "aborted" {
		t.Fatal("canceled request was not rejected", w.Code, w.Body.String())
	}
	r := get("aborted")
	if r.Rejected == nil || r.Rejected.ID != "aborted" || r.Rejected.Status != 408 || r.Receipt != nil || r.Stage != "" || r.ApplyGate == "" || r.ApplyGate == before.ApplyGate || get("").Rejected != nil || get("live").Receipt == nil || !r.AppliedAt.Equal(before.AppliedAt) {
		t.Fatal("incorrect pre-commit abort", r)
	}
	for _, req := range []coreapi.ApplyRequest{{ID: "late", Gate: before.ApplyGate}, {ID: "legacy"}, {ID: "live", Gate: r.ApplyGate}, {ID: "aborted", Gate: r.ApplyGate}, {Gate: r.ApplyGate}} {
		if h.claimApply(req) || get("aborted").Rejected == nil || get("").ApplyGate != r.ApplyGate {
			t.Fatal("stale, duplicate or ungated request consumed authority")
		}
	}
	if !h.claimApply(coreapi.ApplyRequest{ID: "new", Gate: r.ApplyGate}) || get("live").Receipt != nil || get("aborted").Rejected != nil || get("").Stage == "" {
		t.Fatal("claim and busy stage were not atomic")
	}
	h.beginCommit()
	h.setStage("") // simulate interrupted finalization
	if old := get("live"); old.Receipt != nil || old.ConfigHash != "" || !old.AppliedAt.IsZero() {
		t.Fatal("post-commit interruption advertised stale ownership", old)
	}
	h.recordApply("previous", &coreapi.ApplyResponse{ID: "new"})
	if got := get("new"); got.Receipt == nil || !got.AppliedAt.Equal(got.Receipt.AppliedAt) || got.ConfigHash != before.ConfigHash || get("live").Receipt != nil {
		t.Fatal("invalid committed generation", got)
	}
}
