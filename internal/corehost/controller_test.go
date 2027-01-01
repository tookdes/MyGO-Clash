package corehost

import (
	"net"
	"testing"

	"github.com/metacubex/chi"
	mhttp "github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

func TestDashboardReservationPreservesPreviousController(t *testing.T) {
	h := &host{life: t.Context(), ctrl: controller{Addr: "127.0.0.1:12345", Secret: "previous"}}
	stopped := false
	h.stopTCP = func() { stopped = true }
	candidate := controller{Addr: "127.0.0.1:0", Secret: "new"}
	l, err := h.prepareTCP(t.Context(), candidate)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	candidate.Addr = l.Addr().String()
	if other, err := net.Listen("tcp4", candidate.Addr); err == nil {
		other.Close()
		t.Fatal("controller reservation did not hold the address")
	}
	if other, err := h.prepareTCP(t.Context(), candidate); err == nil {
		other.Close()
		t.Fatal("busy controller address accepted")
	}
	if stopped || h.ctrl.Secret != "previous" {
		t.Fatal("preflight changed the previous controller")
	}
	if err := h.updateTCP(candidate, l); err != nil {
		t.Fatal("did not adopt the prebound socket", err)
	}
	defer h.stopTCP()
	if !stopped || h.ctrl.Secret != "new" {
		t.Fatal("did not rotate controller credentials")
	}
}

func TestDashboardEmbeddedRoutes(t *testing.T) {
	// Same registration shape as mihomo's router, without starting IPC.
	ipc := chi.NewRouter()
	h := new(host)
	ok := func(w mhttp.ResponseWriter, _ *mhttp.Request) { w.WriteHeader(204) }
	ipc.Group(func(r chi.Router) {
		r.Get("/version", ok)
		r.Get("/logs", ok)
		r.Get("/mygo/early", ok)
		sub := chi.NewRouter()
		sub.Get("/", ok)
		sub.Put("/{name}", func(w mhttp.ResponseWriter, req *mhttp.Request) {
			if chi.URLParam(req, "name") != "node%2Fone" {
				t.Error("lost encoded proxy name")
			}
			w.WriteHeader(204)
		})
		r.Mount("/proxies", sub)
		for _, path := range []string{"/upgrade", "/storage"} {
			blocked := chi.NewRouter()
			blocked.Post("/ui", ok)
			blocked.Put("/key", ok)
			r.Mount(path, blocked)
		}
		h.routes(r)
	})
	api := dashboard(h.public, controller{Secret: "secret", Origins: []string{"https://ui.example"}, Private: true})
	for _, tc := range []struct {
		method, path, authorization, upgrade string
		want                                 int
	}{
		{"GET", "/version", "Bearer secret", "", 204},
		{"GET", "/version", "secret", "", 401},
		{"GET", "/logs?token=secret", "", "", 401},
		{"GET", "/logs?token=secret", "", "websocket", 426}, // accepted token; incomplete handshake
		{"GET", "/mygo/logs", "Bearer secret", "", 404},
		{"POST", "/upgrade/ui", "Bearer secret", "", 404},
		{"PUT", "/storage/key", "Bearer secret", "", 404},
		{"GET", "/logs?token=bad", "Bearer secret", "websocket", 401},
		{"GET", "/proxies", "Bearer secret", "", 204},
		{"PUT", "/proxies/node%2Fone", "Bearer secret", "", 204},
		{"GET", "/mygo/early", "Bearer secret", "", 404},
		{"GET", "/mygo/health", "Bearer secret", "", 404},
		{"POST", "/mygo/apply", "Bearer secret", "", 404},
		{"POST", "/%6dygo/apply", "Bearer secret", "", 404},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set("Authorization", tc.authorization)
		r.Header.Set("Upgrade", tc.upgrade)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
	for _, origin := range []string{"https://ui.example", "https://other.example"} {
		r := httptest.NewRequest("OPTIONS", "/proxies", nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("Access-Control-Request-Method", "PUT")
		r.Header.Set("Access-Control-Request-Headers", "Authorization")
		r.Header.Set("Access-Control-Request-Private-Network", "true")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		allowed := w.Header().Get("Access-Control-Allow-Origin") == origin && w.Header().Get("Access-Control-Allow-Private-Network") == "true"
		if allowed != (origin == "https://ui.example") {
			t.Fatal(origin, w.Header())
		}
	}
}
