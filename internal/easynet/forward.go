package easynet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

type overlay interface {
	Listen(string, string) (net.Listener, error)
	ListenPacket(string, string) (net.PacketConn, error)
	Dial(context.Context, string, string) (net.Conn, error)
}

func validateForward(f coreapi.EasyTierForward) error {
	dst, err := netip.ParseAddrPort(f.Target)
	if err != nil || !dst.Addr().Is4() || dst.Port() == 0 || f.ListenPort == 0 || (f.Protocol != "tcp" && f.Protocol != "udp") {
		return errors.New("EasyTier forwarding requires TCP or UDP, a listen port and an IPv4:port target")
	}
	if f.Inbound && !dst.Addr().IsLoopback() || !f.Inbound && !dst.Addr().IsGlobalUnicast() {
		return errors.New("EasyTier inbound targets must be loopback; outbound targets must be unicast overlay addresses")
	}
	return nil
}

type dialTarget func(context.Context, string, string) (net.Conn, error)

// Open the complete set or close all of it. Only the overlay can listen on
// wildcard addresses. The host side is always bound to IPv4 loopback.
func forwardAll(ctx context.Context, i overlay, rules []coreapi.EasyTierForward) (func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	var listeners []io.Closer
	var wg sync.WaitGroup
	stop := func() {
		cancel()
		for _, l := range listeners {
			_ = l.Close()
		}
		wg.Wait()
	}
	for _, f := range rules {
		if err := validateForward(f); err != nil {
			stop()
			return nil, err
		}
		addr := fmt.Sprintf("127.0.0.1:%d", f.ListenPort)
		dial := dialTarget(i.Dial)
		listen, packet := net.Listen, net.ListenPacket
		if f.Inbound {
			addr = fmt.Sprintf(":%d", f.ListenPort)
			dial = (&net.Dialer{}).DialContext
			listen, packet = i.Listen, i.ListenPacket
		}
		if f.Protocol == "tcp" {
			l, err := listen("tcp4", addr)
			if err != nil {
				stop()
				return nil, fmt.Errorf("EasyTier TCP listen failed on port %d", f.ListenPort)
			}
			listeners = append(listeners, l)
			wg.Go(func() { serveTCP(ctx, l, dial, f.Target) })
		} else {
			p, err := packet("udp4", addr)
			if err != nil {
				stop()
				return nil, fmt.Errorf("EasyTier UDP listen failed on port %d", f.ListenPort)
			}
			listeners = append(listeners, p)
			wg.Go(func() { serveUDP(ctx, p, dial, f.Target) })
		}
	}
	return stop, nil
}

func serveTCP(ctx context.Context, l net.Listener, dial dialTarget, target string) {
	var workers sync.WaitGroup
	defer workers.Wait()
	slots := make(chan struct{}, 128)
	for {
		client, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			client.Close()
			continue
		}
		workers.Go(func() {
			defer func() { <-slots }()
			defer client.Close()
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			server, err := dial(dctx, "tcp4", target)
			cancel()
			if err != nil {
				return
			}
			defer server.Close()
			stop := context.AfterFunc(ctx, func() { client.Close(); server.Close() })
			defer stop()
			done := make(chan struct{})
			go func() {
				_, _ = io.Copy(server, client)
				if w, ok := server.(interface{ CloseWrite() error }); ok {
					_ = w.CloseWrite()
				} else {
					server.Close()
				}
				close(done)
			}()
			_, _ = io.Copy(client, server)
			client.Close()
			server.Close()
			<-done
		})
	}
}

// One connected socket per sender keeps simultaneous UDP replies isolated.
func serveUDP(ctx context.Context, p net.PacketConn, dial dialTarget, target string) {
	var workers sync.WaitGroup
	defer workers.Wait()
	var mu sync.Mutex
	flows := map[string]net.Conn{}
	buf := make([]byte, 65535)
	for {
		n, src, err := p.ReadFrom(buf)
		if err != nil {
			return
		}
		key := src.String()
		mu.Lock()
		conn, full := flows[key], len(flows) >= 128
		mu.Unlock()
		if conn == nil {
			if full {
				continue
			}
			dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			conn, err = dial(dctx, "udp4", target)
			cancel()
			if err != nil {
				continue
			}
			mu.Lock()
			flows[key] = conn
			mu.Unlock()
			workers.Go(func() {
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				defer func() {
					conn.Close()
					mu.Lock()
					delete(flows, key)
					mu.Unlock()
				}()
				reply := make([]byte, 65535)
				for {
					_ = conn.SetReadDeadline(time.Now().Add(time.Minute))
					count, err := conn.Read(reply)
					if err != nil {
						return
					}
					if _, err := p.WriteTo(reply[:count], src); err != nil {
						return
					}
				}
			})
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(buf[:n]); err != nil {
			conn.Close()
		}
	}
}
