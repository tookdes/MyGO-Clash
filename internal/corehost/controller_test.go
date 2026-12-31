package corehost

import (
	"testing"

	"github.com/metacubex/chi"
	mhttp "github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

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
		{"GET", "/logs?token=secret", "", "websocket", 204},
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
