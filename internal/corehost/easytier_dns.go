package corehost

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/mihomo/dns"
	D "github.com/miekg/dns"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/easynet"
)

// All writes are serialized by applyMu. DNS readers never take that lock.
type meshDNSClient struct {
	current    atomic.Pointer[coreapi.EasyTierDNS]
	unregister func()
}

func (c *meshDNSClient) bind(next *coreapi.EasyTierDNS) {
	old := c.current.Swap(next)
	if next != nil && old != nil && next.Name == old.Name {
		return
	}
	if c.unregister != nil {
		c.unregister()
		c.unregister = nil
	}
	if next != nil {
		c.unregister = dns.RegisterEasyTierDnsClient(next.Name, c)
	}
}

func (c *meshDNSClient) Address() string  { return "MyGO EasyTier DNS" }
func (c *meshDNSClient) ResetConnection() {}

func (c *meshDNSClient) ExchangeContext(_ context.Context, req *D.Msg) (*D.Msg, error) {
	if len(req.Question) != 1 {
		return new(D.Msg).SetRcode(req, D.RcodeFormatError), nil
	}
	q := req.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	msg := new(D.Msg).SetReply(req)
	msg.Authoritative = true
	records := c.current.Load()
	if records != nil && records.Unavailable {
		msg.Authoritative = false
		msg.Rcode = D.RcodeServerFailure
	} else if records == nil || !strings.HasSuffix(name, ".et.net") || !easynet.IsOverlayIPv4(records.Hosts[name]) {
		msg.Rcode = D.RcodeNameError
	} else if q.Qclass == D.ClassINET && (q.Qtype == D.TypeA || q.Qtype == D.TypeANY) {
		// Zero TTL: mihomo otherwise serves stale answers while refreshing
		// them, including when a formerly unique name becomes ambiguous.
		msg.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: q.Name, Rrtype: D.TypeA, Class: D.ClassINET}, A: records.Hosts[name].AsSlice()}}
	}
	return msg, nil
}

func (h *host) updateEasyTierDNS(w mhttp.ResponseWriter, r *mhttp.Request) {
	var next coreapi.EasyTierDNS
	if !readJSON(w, r, &next) {
		return
	}
	h.applyMu.Lock()
	defer h.applyMu.Unlock()
	old := h.etDNS.current.Load()
	if old == nil || old.Name != next.Name || old.Revision >= next.Revision || r.Context().Err() != nil {
		writeError(w, http.StatusConflict, errors.New("obsolete EasyTier DNS snapshot"))
		return
	}
	h.etDNS.current.Store(&next)
	w.WriteHeader(http.StatusNoContent)
}
