package app

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"golang.org/x/net/netutil"

	"github.com/mygo-clash/mygo-clash/internal/agent"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/paths"
	"github.com/mygo-clash/mygo-clash/internal/secure"
)

// The control socket serves the methods of package agent to the command
// line and the MCP server: on a Unix socket in the data directory, which
// only the user can enter, with a token the app writes beside it for the
// user alone and changes at each start. Settings → agent.enabled turns it
// off.

type controlServer struct {
	mu     sync.Mutex
	srv    *http.Server
	cancel context.CancelFunc
	sock   string
	tokenF string
	token  string
}

var control controlServer
var controlSlots = make(chan struct{}, 8)

// applyControl serves the control socket, or stops it, as the settings
// say.
func (a *App) applyControl(st config.Settings) {
	if st.Agent.Enabled {
		if err := control.start(a); err != nil {
			log.Printf("agent control: %v", err)
		}
	} else {
		// Apart: the call that turned it off may be one of the socket's,
		// which the shutdown would wait for.
		go func() {
			control.mu.Lock()
			defer control.mu.Unlock()
			if !a.settings.Get().Agent.Enabled {
				control.stopLocked()
			}
		}()
	}
}

func (cs *controlServer) start(a *App) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.srv != nil || !a.settings.Get().Agent.Enabled || a.stopping() {
		return nil
	}
	sock, err := paths.ControlSocket(a.dirs.Data, a.slug)
	if err != nil {
		return err
	}
	if conn, err := net.DialTimeout("unix", sock, 500*time.Millisecond); err == nil {
		_ = conn.Close()
		return fmt.Errorf("%s is served by another process", sock)
	}
	_ = os.Remove(sock) // left by a crash
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	_ = os.Chmod(sock, 0o600)
	token := hex.EncodeToString(secure.RandomBytes(32))
	tokenF := paths.ControlToken(a.dirs.Data)
	if err := secure.WriteFileAtomic(tokenF, []byte(token+"\n"), 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+agent.CallPath, func(w http.ResponseWriter, r *http.Request) {
		a.serveControl(w, r, token)
	})
	life, cancel := context.WithCancel(a.ctx)
	cs.cancel = cancel
	cs.srv = &http.Server{
		BaseContext: func(net.Listener) context.Context { return life },
		Handler:     mux, MaxHeaderBytes: 16 << 10,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		IdleTimeout: 30 * time.Second, WriteTimeout: 4 * time.Minute,
	}
	cs.sock, cs.tokenF, cs.token = sock, tokenF, token
	srv := cs.srv
	go func() {
		// Limit connections before authorization as well as handlers after it.
		if err := srv.Serve(netutil.LimitListener(ln, 32)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("agent control: %v", err)
			cs.mu.Lock()
			if cs.srv != srv {
				cs.mu.Unlock()
				return
			}
			cs.stopLocked()
			cs.mu.Unlock()
			// start rechecks consent, lifecycle and socket ownership under mu.
			for delay := time.Second; ; delay = min(time.Minute, delay*2) {
				select {
				case <-a.ctx.Done():
					return
				case <-time.After(delay):
				}
				if cs.start(a) == nil {
					return
				}
			}
		}
	}()
	log.Printf("agent control on %s", sock)
	return nil
}

func (cs *controlServer) stop() {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.stopLocked()
}

func (cs *controlServer) stopLocked() {
	if cs.srv == nil {
		return
	}
	cs.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = cs.srv.Shutdown(ctx)
	_ = os.Remove(cs.sock)
	if token, err := os.ReadFile(cs.tokenF); err == nil && bytes.Equal(bytes.TrimSpace(token), []byte(cs.token)) {
		_ = os.Remove(cs.tokenF)
	}
	cs.srv, cs.token = nil, ""
	log.Printf("agent control off")
}

// Opting into the socket does not authorize changing network state. Even
// a read-only latency query actively sends traffic to an arbitrary target.
func allowControlMethod(permissions config.Agent, name string) bool {
	method, known := agent.MethodByName(name)
	return known && permissions.Enabled && (permissions.AllowChanges || (method.ReadOnly && method.Name != "proxies.delay"))
}

func (a *App) serveControl(w http.ResponseWriter, r *http.Request, token string) {
	reply := func(status int, resp agent.Response) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(resp)
	}
	if a.settings != nil && !a.settings.Get().Agent.Enabled {
		reply(http.StatusForbidden, agent.Response{Error: "agent control is disabled"})
		return
	}
	if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get(agent.TokenHeader)), []byte(token)) != 1 {
		reply(http.StatusUnauthorized, agent.Response{Error: "bad control token"})
		return
	}
	select {
	case controlSlots <- struct{}{}:
		defer func() { <-controlSlots }()
	default:
		reply(http.StatusTooManyRequests, agent.Response{Error: "too many concurrent calls"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, agent.MaxRequestBytes))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		reply(http.StatusRequestEntityTooLarge, agent.Response{Error: "control request too large"})
		return
	}
	var req agent.Request
	if err != nil || !json.Valid(body) || decodeControl(body, &req) != nil {
		reply(http.StatusBadRequest, agent.Response{Error: "bad request"})
		return
	}
	h, ok := controlHandlers[req.Method]
	if !ok {
		reply(http.StatusNotFound, agent.Response{Error: "unknown method"})
		return
	}
	ctx, cancel := context.WithTimeout(from(r.Context(), "agent"), 3*time.Minute)
	defer cancel()
	if err := a.waitReady(ctx); err != nil {
		reply(http.StatusServiceUnavailable, agent.Response{Error: errNotReady.Error()})
		return
	}
	// Recheck after decoding and startup: a concurrent opt-out must also
	// apply to requests which were already waiting for a body.
	if a.settings == nil || !allowControlMethod(a.settings.Get().Agent, req.Method) || ctx.Err() != nil {
		reply(http.StatusForbidden, agent.Response{Error: "operation not permitted; check local Agent permissions in Advanced settings"})
		return
	}
	args := req.Args
	if len(bytes.TrimSpace(args)) == 0 || string(bytes.TrimSpace(args)) == "null" {
		args = json.RawMessage("{}")
	}
	v, err := h(ctx, a, args)
	if err != nil {
		reply(http.StatusOK, agent.Response{Error: agent.ScrubURLs(err.Error())})
		return
	}
	result, err := json.Marshal(v)
	if err != nil || len(result) > agent.MaxResponseBytes-64 {
		reply(http.StatusInternalServerError, agent.Response{Error: "invalid or oversized result"})
		return
	}
	log.Printf("agent: %s", req.Method)
	reply(http.StatusOK, agent.Response{Result: result})
}

func decodeControl(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// decodeArgs decodes the arguments of a call, refusing unknown ones.
func decodeArgs[T any](raw json.RawMessage) (T, error) {
	var v T
	if err := decodeControl(raw, &v); err != nil {
		return v, fmt.Errorf("arguments: %w", err)
	}
	return v, nil
}
