package corehost

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/listener"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestBindIPv6MihomoFormat(t *testing.T) {
	for _, host := range []string{"::", "[::]"} {
		g := new(config.General)
		g.AllowLan, g.BindAddress, g.MixedPort = true, host, 7897
		if err := preflightListeners(t.Context(), &config.Config{General: g}, &listener.Ports{MixedPort: g.MixedPort}); err != nil {
			t.Fatal(err)
		}
		// listener.genAddr in the locked mihomo version concatenates host:port.
		joined := g.BindAddress + ":" + strconv.Itoa(g.MixedPort)
		if ip, port, err := net.SplitHostPort(joined); err != nil || ip != "::" || port != "7897" {
			t.Fatalf("%s became %s: %v", host, joined, err)
		}
	}
}

func TestProbeOnlyLastRejectedSocket(t *testing.T) {
	for _, kind := range []string{"HTTP", "SOCKS", "DNS", "controller", "mixed"} {
		t.Run(kind, func(t *testing.T) {
			var addr string
			var closeSocket func() error
			if kind == "SOCKS" || kind == "DNS" {
				p, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				addr, closeSocket = p.LocalAddr().String(), p.Close
			} else {
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				addr, closeSocket = l.Addr().String(), l.Close
			}
			defer closeSocket()
			h := &host{receipt: &coreapi.ApplyResponse{ID: "running"}}
			err := checkBind(t.Context(), kind, addr, true)
			if err == nil {
				t.Fatal("expected busy port")
			}
			w := httptest.NewRecorder()
			h.rejectBind(w, "rejected", err)
			var body coreapi.ErrorBody
			if w.Code != 409 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.BindRetryID != "rejected" {
				t.Fatal(w.Code, w.Body.String())
			}
			probe := func(id string, code int, want bool) {
				t.Helper()
				w := httptest.NewRecorder()
				h.retryBind(w, httptest.NewRequest("POST", coreapi.PathRetryBind, strings.NewReader(strconv.Quote(id))))
				if w.Code != code || code == 200 && strings.TrimSpace(w.Body.String()) != strconv.FormatBool(want) || h.receipt.ID != "running" {
					t.Fatal(id, w.Code, w.Body.String())
				}
			}
			probe("running", 409, false)
			probe("rejected", 200, false)
			if err := closeSocket(); err != nil {
				t.Fatal(err)
			}
			probe("rejected", 200, true)
			if err := checkBind(t.Context(), kind, addr, true); err != nil {
				t.Fatal("probe kept socket", err)
			}
		})
	}
}
