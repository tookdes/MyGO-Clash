package easynet

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	et "github.com/easytier/easytier/easytier-go"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestRejectedReplacementKeepsRunningNode(t *testing.T) {
	// Empty home forces identity preparation to fail without touching disk.
	n := NewNode("")
	old := &coreapi.EasyTierConfig{Enabled: true, ID: "old"}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n.cfg, n.cancel, n.done = old, cancel, make(chan struct{})
	close(n.done)
	n.publish(nil, pending("Running", ""))
	for _, c := range []coreapi.EasyTierConfig{
		{Enabled: true, ID: "bad-render"},
		{Enabled: true, ID: "bad-identity", ConfigServer: "token"},
		{Enabled: true, ID: "bad-server", ConfigServer: "tcp://missing-token"},
		{Enabled: true, ID: "bad-address", NetworkName: "net", Peers: []string{"udp://192.0.2.1:11010"}, IPv4: "bad"},
	} {
		if err := n.Configure(&c); err == nil {
			t.Fatalf("accepted invalid replacement %s", c.ID)
		}
		if n.cfg != old || ctx.Err() != nil || n.Status().BackendState != "Running" {
			t.Fatalf("%s interrupted the old instance", c.ID)
		}
	}
	n.Close()
	if ctx.Err() == nil || n.Status().BackendState != "Stopped" {
		t.Fatal("explicit stop did not release the old instance")
	}
}

type failedManagement struct{ fakeManagement }

func (failedManagement) ListRoute(context.Context) ([]*et.Route, error) {
	return nil, errors.New("backend: tcp://config.example:22020/token?key=private")
}

func TestNetworkFailureNoCredentials(t *testing.T) {
	c := coreapi.EasyTierConfig{ConfigServer: "tcp://config.example:22020/token", NetworkSecret: "private", Peers: []string{"udp://peer.example:11010"}}
	_, err := snapshot(t.Context(), failedManagement{})
	if err == nil || strings.Contains(err.Error(), "token") {
		t.Fatal("route RPC error was lost or not sanitized")
	}
	for _, failure := range []error{err, errors.New(c.ConfigServer + c.NetworkSecret + c.Peers[0]), errors.New("token=token, peer.example")} {
		message := publicError(failure, c)
		if message == "" || strings.Contains(message, "example") || strings.Contains(message, "token") || strings.Contains(message, "private") {
			t.Fatal("unsafe or missing connection error")
		}
	}
}

type fakeListener struct {
	net.Listener
	closed chan struct{}
}

func (l *fakeListener) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}

func (l *fakeListener) Close() error {
	close(l.closed)
	return nil
}

type fakeOverlay struct {
	overlay
	listener *fakeListener
	binds    []string
}

func (o *fakeOverlay) Dial(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("unexpected simulated dial")
}

func (o *fakeOverlay) Listen(network, address string) (net.Listener, error) {
	o.binds = append(o.binds, network+address)
	return o.listener, nil
}

func (o *fakeOverlay) ListenPacket(network, address string) (net.PacketConn, error) {
	o.binds = append(o.binds, network+address)
	return nil, errors.New("occupied")
}

func TestForwardRollback(t *testing.T) {
	f := coreapi.EasyTierForward{Inbound: true, Protocol: "tcp", ListenPort: 443, Target: "127.0.0.1:8443"}
	if _, err := render(coreapi.EasyTierConfig{ConfigServer: "token", Forwards: []coreapi.EasyTierForward{f, f}}); err == nil {
		t.Fatal("duplicate TCP binding accepted")
	}
	o := &fakeOverlay{listener: &fakeListener{closed: make(chan struct{})}}
	_, err := forwardAll(t.Context(), o, []coreapi.EasyTierForward{
		{Inbound: true, Protocol: "tcp", ListenPort: 443, Target: "127.0.0.1:8443"},
		{Inbound: true, Protocol: "udp", ListenPort: 53, Target: "127.0.0.1:5353"},
	})
	if err == nil || strings.Join(o.binds, ",") != "tcp4:443,udp4:53" {
		t.Fatalf("unexpected simulated listeners: %v, %v", o.binds, err)
	}
	select {
	case <-o.listener.closed:
	default:
		t.Fatal("TCP listener leaked after UDP failure")
	}
}
