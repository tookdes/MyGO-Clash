package corehost

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/metacubex/chi"
	mhttp "github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub/route"
	"github.com/metacubex/mihomo/log"
)

// mihomo v1.19.36 builds the embedded API before invoking route.Register
// callbacks. Mount only its public endpoints, not the private router itself.
// This keeps its handlers (including upgrades and streaming) on the real TCP
// connection and never gives dashboard requests a private LocalAddr.
func dashboard(routes []chi.Route, c controller) mhttp.Handler {
	r := chi.NewRouter()
	route.Cors{AllowOrigins: c.Origins, AllowPrivateNetwork: c.Private}.Apply(r)
	if c.Secret != "" {
		r.Use(func(next mhttp.Handler) mhttp.Handler {
			return mhttp.HandlerFunc(func(w mhttp.ResponseWriter, req *mhttp.Request) {
				token, bearer := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
				if !bearer {
					token = ""
				}
				if req.Header.Get("Upgrade") == "websocket" && req.URL.Query().Get("token") != "" {
					token = req.URL.Query().Get("token")
				}
				if subtle.ConstantTimeCompare([]byte(token), []byte(c.Secret)) != 1 {
					writeJSON(w, mhttp.StatusUnauthorized, route.ErrUnauthorized)
					return
				}
				next.ServeHTTP(w, req)
			})
		})
	}
	for _, rt := range routes {
		switch rt.Pattern {
		case "/logs":
			r.Get(rt.Pattern, streamLogs)
		case "/", "/traffic", "/memory", "/version":
			if get := rt.Handlers["GET"]; get != nil {
				r.Method("GET", rt.Pattern, get)
			}
		case "/configs/*", "/proxies/*", "/group/*", "/rules/*", "/connections/*", "/providers/proxies/*", "/providers/rules/*", "/cache/*", "/dns/*":
			if sub, ok := rt.SubRoutes.(mhttp.Handler); ok {
				r.Mount(strings.TrimSuffix(rt.Pattern, "/*"), sub)
			}
		}
	}
	return r
}

type dashboardConn struct{}

func dashboardConfig(c *config.Controller) controller {
	if c == nil || c.ExternalController == "" {
		return controller{}
	}
	return controller{Addr: c.ExternalController, Secret: c.Secret, Origins: c.Cors.AllowOrigins, Private: c.Cors.AllowPrivateNetwork}
}

func (h *host) controllerAlive() bool {
	if h.stopTCP == nil {
		return false
	}
	select {
	case <-h.controllerDone:
		return false
	default:
		return true
	}
}

// Hold the real listener across ApplyConfig. Never leave the previous
// controller open with stale credentials after committing a change.
func (h *host) prepareTCP(ctx context.Context, c controller) (net.Listener, error) {
	if c.Addr == "" || c.Addr == h.ctrl.Addr && h.controllerAlive() {
		return nil, nil
	}
	return inbound.NewListenConfig().Listen(ctx, "tcp", c.Addr)
}

// Serialized by applyMu. ReCreateServer also tears down unix/pipe servers,
// so only call it once at bootstrap; own the optional TCP listener here.
func (h *host) updateTCP(c controller, l net.Listener) error {
	if c.Addr == h.ctrl.Addr && c.Secret == h.ctrl.Secret && slices.Equal(c.Origins, h.ctrl.Origins) && c.Private == h.ctrl.Private && (c.Addr == "" || h.controllerAlive()) {
		return nil
	}
	if h.stopTCP != nil {
		h.stopTCP()
		h.stopTCP, h.controllerDone = nil, nil
	}
	// Keep the committed intent even if the same-address rebind fails.
	h.ctrl = c
	if c.Addr == "" {
		return nil
	}
	if l == nil { // same-address secret or CORS rotation: fail closed
		var err error
		l, err = h.prepareTCP(h.life, c)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancel(h.life)
	api := dashboard(h.public, c)
	s := &mhttp.Server{
		// Bound incomplete headers and idle keep-alives, not live streams.
		MaxHeaderBytes:    32 << 10,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, dashboardConn{}, conn)
		},
		Handler: mhttp.HandlerFunc(func(w mhttp.ResponseWriter, r *mhttp.Request) {
			// Server.Close does not cover hijacked WebSockets on secret rotation.
			if r.Header.Get("Upgrade") == "websocket" {
				conn := r.Context().Value(dashboardConn{}).(net.Conn)
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
			}
			api.ServeHTTP(w, r)
		}),
	}
	done := make(chan struct{})
	h.controllerDone = done
	h.stopTCP = func() {
		cancel()
		_ = l.Close()
		_ = s.Close()
	}
	go func() {
		defer close(done)
		defer cancel()
		if err := s.Serve(l); err != nil && !errors.Is(err, mhttp.ErrServerClosed) && ctx.Err() == nil {
			log.Errorln("External controller serve error: %s", err)
		}
	}()
	return nil
}
