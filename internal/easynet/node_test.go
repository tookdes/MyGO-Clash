package easynet

import (
	"context"
	"slices"
	"strings"
	"testing"

	et "github.com/easytier/easytier/easytier-go"
	"github.com/easytier/easytier/easytier-go/proto/common"
	D "github.com/miekg/dns"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// These tests never construct an EasyTier host, invoke a CLI or bind a socket.
type fakeManagement struct{}

func (fakeManagement) ShowNodeInfo(context.Context) (*et.NodeInfo, error) {
	return &et.NodeInfo{PeerId: 1, Ipv4Addr: "10.0.0.1/24", Hostname: "self", Config: "secret"}, nil
}

func (fakeManagement) ListPeer(context.Context) ([]*et.PeerInfo, error) {
	return []*et.PeerInfo{{PeerId: 1}, {PeerId: 2}}, nil
}

func (fakeManagement) ListRoute(context.Context) ([]*et.Route, error) {
	return []*et.Route{{PeerId: 2, Hostname: "test", Ipv4Addr: &common.Ipv4Inet{Address: &common.Ipv4Addr{Addr: 0x0a000002}}, ProxyCidrs: []string{"192.168.0.7/24", "0.0.0.0/0", "bad"}}}, nil
}

func TestSnapshotDNS(t *testing.T) {
	st, err := snapshot(t.Context(), fakeManagement{})
	if err != nil || st.IPv4 != "10.0.0.1" || len(st.Peers) != 1 || !slices.Equal(st.Routes, []string{"192.168.0.0/24"}) {
		t.Fatalf("snapshot: %+v, %v", st, err)
	}
	n := NewNode("")
	n.publish(nil, st)
	dns := DNSClient{Name: "test", Node: n}
	for _, tc := range []struct {
		name   string
		kind   uint16
		code   int
		answer string
	}{
		{"TEST.et.net.", D.TypeA, D.RcodeSuccess, "10.0.0.2"},
		{"test.et.net.", D.TypeAAAA, D.RcodeSuccess, ""},
		{"2.0.0.10.in-addr.arpa.", D.TypePTR, D.RcodeSuccess, "test.et.net."},
		{"missing.et.net.", D.TypeA, D.RcodeNameError, ""},
	} {
		msg := new(D.Msg).SetQuestion(tc.name, tc.kind)
		out, err := dns.ExchangeContext(t.Context(), msg)
		if err != nil || out.Id != msg.Id || out.Rcode != tc.code {
			t.Fatalf("DNS: %v, %v", out, err)
		}
		if tc.answer == "" && len(out.Answer) != 0 || tc.answer != "" && (len(out.Answer) != 1 || !strings.HasSuffix(out.Answer[0].String(), tc.answer)) {
			t.Fatalf("unexpected DNS answers: %v", out.Answer)
		}
	}
}

func TestConfigAndIdentity(t *testing.T) {
	c := coreapi.EasyTierConfig{ID: "../test", NetworkName: "example", NetworkSecret: "not persisted", Peers: []string{"udp://192.0.2.10:11010"}}
	doc, err := render(c)
	if err != nil || !strings.Contains(doc, "no_tun = true") || !strings.Contains(doc, "accept_dns = false") {
		t.Fatalf("unsafe EasyTier config: %v", err)
	}
	dir := t.TempDir()
	id, err := identity(dir, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := identity(dir, c.ID); err != nil || got != id {
		t.Fatalf("identity changed: %v", err)
	}
	if got, err := identity(dir, "other"); err != nil || got == id {
		t.Fatalf("identity reused: %v", err)
	}
}

func TestRenderPrivateOverlayIPv4(t *testing.T) {
	enc, pm := true, true
	c := coreapi.EasyTierConfig{
		NetworkName: "n", NetworkSecret: "s", IPv4: "192.168.192.2/24",
		Peers: []string{"tcp://192.0.2.10:11010", "wss://relay.example:11443/"},
		Encryption: &enc, PrivateMode: &pm, MTU: 1380,
	}
	doc, err := render(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`ipv4 = "192.168.192.2/24"`, "enable_encryption = true", "private_mode = true", "mtu = 1380", `uri = "wss://relay.example:11443/"`} {
		if !strings.Contains(doc, want) {
			t.Fatalf("missing %q:\n%s", want, doc)
		}
	}
}

func TestForwardValidation(t *testing.T) {
	f := coreapi.EasyTierForward{Protocol: "udp", Inbound: true, ListenPort: 5353, Target: "127.0.0.1:53"}
	if err := validateForward(f); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"10.0.0.1:53", "0.0.0.0:53", "127.0.0.1:0", "localhost:53"} {
		f.Target = target
		if validateForward(f) == nil {
			t.Fatalf("accepted unsafe inbound target %s", target)
		}
	}
	f.Protocol, f.Target, f.Inbound = "tcp", "10.0.0.2:443", false
	if err := validateForward(f); err != nil {
		t.Fatal(err)
	}
}

func TestCLIJSON(t *testing.T) {
	st := coreapi.EasyTierStatus{IPv4: "10.0.0.1"}
	readPeers(&st, []byte(`[{"route":{"ipv4_addr":"10.0.0.2/24","hostname":"mesh"}},{"ipv4_addr":"10.0.0.1"}]`), []byte(`{"routes":[{"ipv4_addr":"10.0.0.2","proxy_cidrs":["192.168.1.0/24"]}]}`))
	if len(st.Peers) != 1 || st.Peers[0].Hostname != "mesh" || !slices.Equal(st.Routes, []string{"192.168.1.0/24"}) {
		t.Fatalf("CLI status: %+v", st)
	}
}
