package corehost

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/metacubex/chi"
	mhttp "github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/hub/route"
	"github.com/metacubex/mihomo/log"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestLogStreamDisconnect(t *testing.T) {
	for _, transport := range []string{"ipc", "websocket"} {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ipc := chi.NewRouter()
			ipc.Get("/logs", func(w mhttp.ResponseWriter, r *mhttp.Request) { w.WriteHeader(500) })
			h := new(host)
			h.routes(ipc)
			api := dashboard(h.public, controller{Secret: "test", Origins: []string{"https://ui.example"}})
			done := make(chan struct{})
			s := httptest.NewServer(mhttp.HandlerFunc(func(w mhttp.ResponseWriter, r *mhttp.Request) {
				defer close(done)
				if transport == "ipc" {
					ipc.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), mhttp.LocalAddrContextKey, &net.UnixAddr{Net: "unix"})))
				} else {
					api.ServeHTTP(w, r)
				}
			}))
			defer s.Close()
			if transport == "ipc" {
				req, _ := http.NewRequestWithContext(ctx, "GET", s.URL+coreapi.PathLogs+"?level=error", nil)
				client := &http.Client{Transport: &http.Transport{}}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Fatal(resp.Status)
				}
			} else {
				url := "ws" + strings.TrimPrefix(s.URL, "http") + "/logs?token=test&level=warning&format=structured"
				ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"https://ui.example"}}, HTTPClient: &http.Client{Transport: &http.Transport{}}})
				if err != nil {
					t.Fatal(err)
				}
				defer ws.CloseNow()
				// A ping round-trip ensures CloseRead is running after the handshake.
				go func() {
					if ws.Ping(ctx) == nil {
						log.Debugln("filtered")
						log.Warnln("test warning")
					}
				}()
				_, data, err := ws.Read(ctx)
				var line route.LogStructured
				if err != nil || json.Unmarshal(data, &line) != nil || line.Level != "warn" || line.Message != "test warning" {
					t.Fatalf("log: %s, %v", data, err)
				}
				ws.CloseNow()
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("idle subscription survived disconnect")
			}
		})
	}
}
