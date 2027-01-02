package corehost

import (
	"crypto/rand"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// applyMu serializes writers. Under stateMu, make consumption and the busy
// stage one observation: even a POST delayed before decoding cannot overtake
// a newer transaction. Legacy callers can use a fresh core without a gate.
func (h *host) claimApply(req coreapi.ApplyRequest) bool {
	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	if req.Gate != "" {
		if req.Gate != h.gate || req.ID == "" {
			return false
		}
	} else if h.gated {
		return false
	}
	if req.ID != "" && (h.receipt != nil && h.receipt.ID == req.ID || h.rejected != nil && h.rejected.ID == req.ID) {
		return false
	}
	h.gated = req.Gate != ""
	h.gate, h.stage, h.rejected = rand.Text(), "geo", nil
	return true
}

// A preflight failure never invalidates the live receipt. Keep only a safe,
// bounded negative acknowledgement; parser errors can contain credentials.
func (h *host) recordRejection(id string, status int, bind bool) {
	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	h.rejected = &coreapi.ApplyRejection{ID: id, Status: status, BindRetry: bind}
}

// Once the first live mutation is possible the previous revision must never
// be advertised again, even on shutdown or a missing final acknowledgement.
func (h *host) beginCommit() {
	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	h.stage, h.receipt, h.hash, h.appliedAt = "commit", nil, "", time.Time{}
}
