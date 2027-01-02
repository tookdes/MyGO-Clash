// Package e2e provides local-only probes shared by the headless app and
// isolated Linux TUN tests. It is not linked into the desktop application.
package e2e

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/miekg/dns"
)

// Echo nodes terminate SOCKS locally, never dial the requested destination.
// Bind every reply to the actual node AND the destination it observed, so a
// direct connection, stale selection or lost fake-IP mapping cannot pass.
type Node struct {
	Name string
	Port int
}

func NewNode(t *testing.T, name string) Node {
	t.Helper()
	for range 16 {
		tcp, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udp, err := net.ListenPacket("udp4", tcp.Addr().String())
		if err != nil {
			tcp.Close()
			continue
		}
		n := Node{name, tcp.Addr().(*net.TCPAddr).Port}
		t.Cleanup(func() { tcp.Close(); udp.Close() })
		go func() {
			for {
				c, err := tcp.Accept()
				if err != nil {
					return
				}
				go n.serveTCP(c)
			}
		}()
		go n.serveUDP(udp)
		return n
	}
	t.Fatal("no free loopback TCP/UDP port for echo node")
	return Node{}
}

func (n Node) YAML() string {
	return fmt.Sprintf("{name: %s, type: socks5, server: 127.0.0.1, port: %d, udp: true}", n.Name, n.Port)
}

func (n Node) transform(dst string, data []byte) {
	mask := sha256.Sum256([]byte(n.Name + "/" + dst))
	for i := range data {
		data[i] ^= mask[i%len(mask)]
	}
}

func (n Node) serveTCP(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(90 * time.Second))
	dst, cmd, _, err := socks5.ServerHandshake(c, nil)
	if err != nil {
		return
	}
	if cmd == socks5.CmdUDPAssociate {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	data := make([]byte, 64<<10)
	for {
		if _, err := io.ReadFull(c, data); err != nil {
			return
		}
		n.transform(dst.String(), data)
		if _, err := c.Write(data); err != nil {
			return
		}
	}
}

func (n Node) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 64<<10)
	for {
		size, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		dst, data, err := socks5.DecodeUDPPacket(buf[:size])
		if err == nil {
			n.transform(dst.String(), data)
			_, _ = pc.WriteTo(buf[:size], from)
		}
	}
}

// CheckMixed requires real transfer through both protocol frontends, the
// expected upstream and a fake address converted back to the original name.
func (n Node) CheckMixed(t *testing.T, ctx context.Context, mixed, resolver string) {
	t.Helper()
	client := dns.Client{Net: "udp4", Timeout: 2 * time.Second}
	resp, _, err := client.ExchangeContext(ctx, new(dns.Msg).SetQuestion("recover.invalid.", dns.TypeA), resolver)
	if err != nil || len(resp.Answer) != 1 {
		t.Fatalf("fake IP query: %v %v", resp, err)
	}
	rr, ok := resp.Answer[0].(*dns.A)
	if !ok || len(rr.A.To4()) != 4 || rr.A.To4()[0] != 198 || rr.A.To4()[1] != 18 {
		t.Fatalf("not a fake IP: %v", resp.Answer)
	}
	const target = "198.51.100.10:443"
	for _, probe := range []struct{ method, target, want string }{
		{"http", target, target},
		{"socks5", rr.A.String() + ":443", "recover.invalid:443"},
	} {
		c, err := Connect(ctx, mixed, probe.method, probe.target)
		if err != nil {
			t.Fatal(err)
		}
		err = n.Stream(c, probe.want)
		c.Close()
		if err != nil {
			t.Fatalf("%s via %s: %v", probe.method, n.Name, err)
		}
	}
	if err := n.Datagram(ctx, mixed, target); err != nil {
		t.Fatalf("UDP via %s: %v", n.Name, err)
	}
}

// Stream checks a whole frame in each direction. It also works on an
// established connection kept across a failed configuration change.
func (n Node) Stream(c net.Conn, dst string) error {
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	data := make([]byte, 64<<10)
	rand.Read(data)
	if _, err := c.Write(data); err != nil {
		return err
	}
	n.transform(dst, data)
	want := sha256.Sum256(data)
	if _, err := io.ReadFull(c, data); err != nil {
		return err
	}
	if sha256.Sum256(data) != want {
		return fmt.Errorf("wrong payload, node or destination; expected %s -> %s", n.Name, dst)
	}
	return nil
}

func Connect(ctx context.Context, mixed, method, target string) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", mixed)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	switch method {
	case "http":
		if _, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err == nil {
			var res *http.Response
			res, err = http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
			if err == nil && res.StatusCode != http.StatusOK {
				err = fmt.Errorf("CONNECT: %s", res.Status)
			}
		}
	case "socks5":
		_, err = socks5.ClientHandshake(c, socks5.ParseAddr(target), socks5.CmdConnect, nil)
	default:
		err = fmt.Errorf("unknown method %q", method)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// Datagram checks both the association's UDP relay and the origin reported
// in each SOCKS reply. With mixed empty it sends raw packets inside netns.
func (n Node) Datagram(ctx context.Context, mixed, dst string) error {
	relay := dst
	if mixed != "" {
		control, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", mixed)
		if err != nil {
			return err
		}
		defer control.Close()
		_ = control.SetDeadline(time.Now().Add(5 * time.Second))
		bound, err := socks5.ClientHandshake(control, socks5.ParseAddr("0.0.0.0:0"), socks5.CmdUDPAssociate, nil)
		if err != nil {
			return err
		}
		if bound.String() != mixed {
			return fmt.Errorf("unexpected UDP relay %s, want %s", bound, mixed)
		}
		relay = mixed
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "udp4", relay)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 8192)
	for _, size := range []int{19, 1232, 4096} {
		payload := make([]byte, size)
		rand.Read(payload)
		packet := payload
		if mixed != "" {
			packet, err = socks5.EncodeUDPPacket(socks5.ParseAddr(dst), payload)
			if err != nil {
				return err
			}
		}
		if _, err := c.Write(packet); err != nil {
			return err
		}
		length, err := c.Read(buf)
		if err != nil {
			return fmt.Errorf("%d-byte datagram: %w", size, err)
		}
		got := buf[:length]
		if mixed != "" {
			var src socks5.Addr
			src, got, err = socks5.DecodeUDPPacket(got)
			if err != nil || src.String() != dst {
				return fmt.Errorf("invalid UDP source %s for %s: %v", src, dst, err)
			}
		}
		n.transform(dst, payload)
		if sha256.Sum256(got) != sha256.Sum256(payload) {
			return fmt.Errorf("wrong UDP payload or node, expected %s (%d bytes)", n.Name, size)
		}
	}
	return nil
}
