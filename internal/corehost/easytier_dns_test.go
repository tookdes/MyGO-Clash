package corehost

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/hub/executor"
	D "github.com/miekg/dns"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestEasyTierInMemoryDNS(t *testing.T) {
	cfg := yamlx.MapOf("dns", yamlx.MapOf("enable", true, "use-hosts", false, "nameserver", []any{"rcode://refused"}, "direct-nameserver", []any{"rcode://refused"}, "proxy-server-nameserver", []any{"rcode://refused"}))
	if _, err := enhance.ApplyMesh(cfg, nil, enhance.EasyTier{Mode: "system", MagicDNS: true}); err != nil {
		t.Fatal(err)
	}
	b, err := yamlx.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Validate parses and closes a candidate without registering a resolver.
	parsed, err := executor.ParseWithBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	defer closeCandidate(parsed)
	c := parsed.DNS
	if c.UseHosts {
		t.Fatal("forced enabled user hosts")
	}
	rs := dns.NewResolver(dns.Config{Main: c.NameServer, Default: c.DefaultNameserver, Policy: c.NameServerPolicy, ProxyServer: c.ProxyServerNameserver, ProxyServerPolicy: c.ProxyServerPolicy, DirectServer: c.DirectNameServer, DirectFollowPolicy: c.DirectFollowPolicy, IPv6: true})
	h := new(host)
	client := &h.etDNS
	defer client.bind(nil)
	update := func(rev uint64, ip string, code int) {
		t.Helper()
		next := coreapi.EasyTierDNS{Name: enhance.MeshDNSName, Revision: rev}
		if ip != "" {
			next.Hosts = map[string]netip.Addr{"nas.et.net": netip.MustParseAddr(ip)}
		}
		body, err := json.Marshal(next)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.updateEasyTierDNS(w, httptest.NewRequest("POST", coreapi.PathEasyTierDNS, bytes.NewReader(body)))
		if w.Code != code {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	check := func(name string, typ uint16, rcode int, addr string) {
		t.Helper()
		for _, r := range []*dns.Resolver{rs.Resolver, rs.ProxyResolver, rs.DirectResolver} {
			q := new(D.Msg).SetQuestion(name, typ)
			msg, err := r.ExchangeContext(t.Context(), q)
			if err != nil || msg.Rcode != rcode || addr == "" && len(msg.Answer) != 0 || addr != "" && (len(msg.Answer) != 1 || msg.Answer[0].(*D.A).A.String() != addr) {
				t.Fatalf("name %s: %v %v", name, msg, err)
			}
		}
	}
	client.bind(&coreapi.EasyTierDNS{Name: enhance.MeshDNSName, Unavailable: true})
	// Until a trusted system table arrives, none of the three resolver
	// paths may cache NXDOMAIN or return an answer from a default server.
	for _, r := range []*dns.Resolver{rs.Resolver, rs.ProxyResolver, rs.DirectResolver} {
		q := new(D.Msg).SetQuestion("NAS.et.net.", D.TypeA)
		if msg, err := client.ExchangeContext(t.Context(), q); err != nil || msg.Authoritative || msg.Rcode != D.RcodeServerFailure {
			t.Fatalf("false authoritative negative: %v %v", msg, err)
		}
		if msg, err := r.ExchangeContext(t.Context(), q); err == nil {
			t.Fatalf("missing table fell through to another DNS server: %v", msg)
		}
	}
	update(1, "10.5.2.1", 204)
	check("NAS.et.net.", D.TypeA, D.RcodeSuccess, "10.5.2.1")
	client.bind(&coreapi.EasyTierDNS{Name: enhance.MeshDNSName})
	check("NAS.et.net.", D.TypeA, D.RcodeNameError, "")
	for i, ip := range []string{"10.5.2.2", "10.5.2.3"} {
		update(uint64(i+1), ip, 204)
		check("NAS.et.net.", D.TypeA, D.RcodeSuccess, ip)
		check("nas.et.net.", D.TypeAAAA, D.RcodeSuccess, "")
		check("unknown.et.net.", D.TypeA, D.RcodeNameError, "")
	}
	update(3, "", 204)
	update(2, "10.5.2.3", 409)
	check("NAS.et.net.", D.TypeA, D.RcodeNameError, "")
	client.bind(nil)
	update(4, "10.5.2.3", 409)
}
