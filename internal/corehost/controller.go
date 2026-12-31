package corehost

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"slices"
	"strings"

	"github.com/metacubex/chi"
	mhttp "github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter/inbound"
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
		case "/", "/logs", "/traffic", "/memory", "/version":
			if get := rt.Handlers["GET"]; get != nil {
				r.Method("GET", rt.Pattern, get)
			}
		case "/configs/*", "/proxies/*", "/group/*", "/rules/*", "/connections/*", "/providers/proxies/*", "/providers/rules/*", "/cache/*", "/dns/*", "/storage/*", "/upgrade/*":
			if sub, ok := rt.SubRoutes.(mhttp.Handler); ok {
				r.Mount(strings.TrimSuffix(rt.Pattern, "/*"), sub)
			}
		}
	}
	return r
}

type dashboardConn struct{}

// Serialized by applyMu. ReCreateServer also tears down unix/pipe servers,
// so only call it once at bootstrap; own the optional TCP listener here.
func (h *host) updateTCP(c controller) error {
	if c.Addr == h.ctrl.Addr && c.Secret == h.ctrl.Secret && slices.Equal(c.Origins, h.ctrl.Origins) && c.Private == h.ctrl.Private {
		return nil
	}
	if h.stopTCP != nil {
		h.stopTCP()
		h.stopTCP, h.ctrl = nil, controller{}
	}
	if c.Addr == "" {
		return nil
	}
	lc := inbound.NewListenConfig()
	lc.SetRouteMark(0)
	l, err := lc.Listen(h.life, "tcp", c.Addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(h.life)
	api := dashboard(h.public, c)
	s := &mhttp.Server{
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
	h.ctrl = c
	h.stopTCP = func() {
		cancel()
		_ = l.Close()
		_ = s.Close()
	}
	go func() {
		if err := s.Serve(l); err != nil && !errors.Is(err, mhttp.ErrServerClosed) && ctx.Err() == nil {
			log.Errorln("External controller serve error: %s", err)
		}
	}()
	return nil
}
