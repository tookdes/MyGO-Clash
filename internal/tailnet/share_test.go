package tailnet

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/tailscale/client/local"
	"github.com/metacubex/tailscale/ipn"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

type prefsTransport struct{ requests []ipn.MaskedPrefs }

func (p *prefsTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	var mp ipn.MaskedPrefs
	if err := json.NewDecoder(r.Body).Decode(&mp); err != nil {
		return nil, err
	}
	p.requests = append(p.requests, mp)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
}

func TestHostnameOnlyPrefs(t *testing.T) {
	tr := new(prefsTransport)
	lc := &local.Client{Transport: tr, OmitAuth: true}
	old := &coreapi.TailscaleConfig{Hostname: "old"}
	cfg := &coreapi.TailscaleConfig{Hostname: "new"}
	if err := applyPrefs(lc, old, cfg); err != nil {
		t.Fatal(err)
	}
	if err := applyPrefs(lc, cfg, cfg); err != nil {
		t.Fatal(err)
	}
	if len(tr.requests) != 1 {
		t.Fatalf("got %d edits", len(tr.requests))
	}
	if mp := tr.requests[0]; !mp.HostnameSet || mp.Hostname != "new" || mp.RouteAllSet || mp.ExitNodeAllowLANAccessSet {
		t.Fatalf("wrong edit: %+v", mp)
	}
}

func sharePair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	a.SetDeadline(time.Now().Add(5 * time.Second))
	b.SetDeadline(time.Now().Add(5 * time.Second))
	return a, b
}

func TestShareHalfClose(t *testing.T) {
	client, a := sharePair(t)
	server, b := sharePair(t)
	go relayShare(t.Context(), a, b, time.Second)
	transfer := func(src, dst *net.TCPConn, msg string) {
		t.Helper()
		if _, err := io.WriteString(src, msg); err != nil {
			t.Fatal(err)
		}
		if err := src.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(dst); err != nil || string(got) != msg {
			t.Fatalf("received %q, %v", got, err)
		}
	}
	transfer(client, server, "request")
	transfer(server, client, "response")
}

func TestShareCleanup(t *testing.T) {
	for _, mode := range []string{"stalled", "error", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			client, a := sharePair(t)
			server, b := sharePair(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			drain := time.Minute
			switch mode {
			case "stalled":
				drain = 50 * time.Millisecond
				if err := client.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			case "error":
				a.SetReadDeadline(time.Now())
			case "cancel":
				cancel()
			}
			done := make(chan struct{})
			go func() {
				relayShare(ctx, a, b, drain)
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("relay stuck")
			}
			for _, peer := range []*net.TCPConn{client, server} {
				if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("peer not closed: %v", err)
				}
			}
		})
	}
}
