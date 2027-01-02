package corehost

import (
	"context"
	"errors"
	"net/http"
	"time"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

var errDNSBind = errors.New("DNS: invalid listen address")

// No configuration, provider, credentials or open socket is retained on a
// failed apply. Even for a privileged core, a retry can only check the exact
// bind it has already attempted. Never dial or send data to the occupant.
type bindConflict struct {
	id, network, address string
	mark                 int
	err                  error
}

func (b *bindConflict) Error() string { return b.err.Error() }
func (b *bindConflict) Unwrap() error { return b.err }

func (h *host) rejectBind(w mhttp.ResponseWriter, id string, err error) {
	body := coreapi.ErrorBody{Message: err.Error(), RejectedID: id}
	var b *bindConflict
	if id != "" && errors.As(err, &b) {
		h.blockedBind = &bindConflict{id: id, network: b.network, address: b.address, mark: b.mark}
		body.BindRetryID = id
	}
	status := preflightStatus(err)
	h.recordRejection(id, status, body.BindRetryID != "")
	writeJSON(w, status, body)
}

func (h *host) retryBind(w mhttp.ResponseWriter, r *mhttp.Request) {
	var id string
	if !readJSON(w, r, &id) {
		return
	}
	if !h.applyMu.TryLock() {
		writeJSON(w, http.StatusOK, false)
		return
	}
	defer h.applyMu.Unlock()
	b := h.blockedBind
	if b == nil || id == "" || b.id != id {
		writeError(w, http.StatusConflict, errors.New("listener check superseded"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	lc := inbound.NewListenConfig()
	lc.SetRouteMark(b.mark)
	var ready bool
	switch b.network {
	case "tcp":
		if l, err := lc.Listen(ctx, "tcp", b.address); err == nil {
			ready = l.Close() == nil
		}
	case "udp":
		if p, err := lc.ListenPacket(ctx, "udp", b.address); err == nil {
			ready = p.Close() == nil
		}
	}
	writeJSON(w, http.StatusOK, ready)
}
