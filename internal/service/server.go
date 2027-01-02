package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/logx"
	"github.com/mygo-clash/mygo-clash/internal/service/netlease"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// Version is the app version of the service's executable, set by main.
var Version = "dev"

// Config is what the service runs with.
type Config struct {
	Slug string
	// Owner is the user allowed to use the service: a UID on Unix, a SID on
	// Windows.
	Owner string
}

// launchOwner is held under lifecycle, independently of individual RPCs.
// A dropped response, sleep or a failed health check is not proof of exit.
type launchOwner struct {
	exited  func() bool
	release func()
}

type server struct {
	cfg     Config
	paths   Paths
	started time.Time

	updating     sync.Mutex // one update at a time
	staged       *[32]byte  // only this service's successfully verified executable
	lifecycle    sync.Mutex // serialize whole stop/start pairs, not just assignment of the PID
	peers        sync.Map   // net.Conn -> *peerMonitor; closed even on malformed HTTP
	owner        *launchOwner
	leasePending atomic.Bool // result of the last lifecycle sweep; never a live OS probe

	mu       sync.Mutex
	core     *exec.Cmd
	coreIn   io.WriteCloser
	coreKill func() error
	coreDone chan struct{}
	coreID   string
	coreErr  string
	tail     *logx.Tail
	logFile  *logx.RotatingFile
	proxy    *httputil.ReverseProxy
}

// Run serves the service until ctx ends.
func Run(ctx context.Context, cfg Config) error {
	if !slugRe.MatchString(cfg.Slug) || !validOwner(cfg.Owner) {
		return errors.New("invalid service name or owner")
	}
	p := Layout(cfg.Slug)
	if p.Bin == "" {
		return errors.New("cannot resolve service folders")
	}
	if err := prepareDirs(p); err != nil {
		return err
	}
	cleanUpdate(p)
	s := &server{
		cfg:     cfg,
		paths:   p,
		started: time.Now(),
		tail:    logx.NewTail(30),
		logFile: &logx.RotatingFile{Path: filepath.Join(p.Logs, "core.log"), MaxSize: 8 << 20, MaxFiles: 3},
	}
	s.recoverNetwork()
	coreAddr := p.CoreSocket
	s.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: "core"})
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return coreapi.Dial(ctx, coreAddr)
			},
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     30 * time.Second,
		},
		FlushInterval: -1, // streams (traffic, logs) flush every write
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeError(w, http.StatusBadGateway, fmt.Errorf("the core is not running: %v", err))
		},
	}
	defer s.logFile.Close()
	defer s.proxy.Transport.(*http.Transport).CloseIdleConnections()
	ln, err := listen(p.Socket, cfg.Owner)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", p.Socket, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PathStatus, s.handleStatus)
	mux.HandleFunc("POST "+PathCoreStart, s.handleStart)
	mux.HandleFunc("POST "+PathCoreStop, s.handleStop)
	mux.HandleFunc("POST "+PathUpdateStage, s.handleUpdateStage)
	mux.HandleFunc("POST "+PathUpdateApply, s.handleUpdateApply)
	mux.Handle("/", s.proxy)
	log.Printf("service %s %s listening on %s for %s", cfg.Slug, Version, p.Socket, cfg.Owner)
	return s.serve(ctx, ln, s.authorize(mux))
}

// Bind before reading headers/body or queuing behind lifecycle. Never
// reopen a possibly recycled PID when Start finally runs.
func (s *server) bindPeer(ctx context.Context, c net.Conn) context.Context {
	ctx = connContext(ctx, c)
	peer := peerOf(ctx)
	if peer.PID <= 0 || allowed(ctx, s.cfg.Owner) != nil {
		return ctx
	}
	owner, err := trackConnection(c, peer.PID)
	if err != nil {
		return ctx // status etc. still work; Start fails closed
	}
	peer.monitor = &peerMonitor{owner: owner, refs: 1}
	s.peers.Store(c, peer.monitor)
	return context.WithValue(ctx, peerKey{}, peer)
}

func (s *server) peerState(c net.Conn, state http.ConnState) {
	if state == http.StateClosed || state == http.StateHijacked {
		if m, ok := s.peers.LoadAndDelete(c); ok {
			m.(*peerMonitor).release()
		}
	}
}

func (s *server) serve(ctx context.Context, ln net.Listener, handler http.Handler) error {
	ctx, cancelRequests := context.WithCancel(ctx)
	srv := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    32 << 10,
		IdleTimeout:       60 * time.Second,
		ConnContext:       s.bindPeer,
		ConnState:         s.peerState,
	}
	// Shutdown closes the listener before waiting for handlers, so Serve
	// returns and starts core cleanup concurrently with HTTP draining.
	context.AfterFunc(ctx, func() {
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			_ = srv.Close()
		}
	})
	err := srv.Serve(ln)
	cancelRequests() // also unblock in-flight starts on listener failure
	stopErr := s.stopCore()
	if errors.Is(err, http.ErrServerClosed) {
		return stopErr
	}
	return errors.Join(err, stopErr)
}

// authorize lets only the owner and the administrator in.
func (s *server) authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := allowed(r.Context(), s.cfg.Owner); err != nil {
			writeError(w, http.StatusForbidden, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Version: Version, Revision: Revision, Updates: UpdateKey != "", UpdateKey: UpdateKey, Name: s.cfg.Slug, PID: os.Getpid(), StartedAt: s.started, Home: s.paths.Home}
	st.NetLeasePending = s.leasePending.Load()
	if s.core != nil {
		// Only an unexpected exit leaves a failed command. A deliberate
		// stop clears it and must not look like a crash to the supervisor.
		st.CoreError = s.coreErr
		select {
		case <-s.coreDone:
		default:
			st.CoreRunning = true
			st.CorePID = s.core.Process.Pid
			st.CoreID = s.coreID
		}
	}
	return st
}

func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.status()
	if !st.CoreRunning {
		// A lost Start response may trigger a status probe while the new
		// process is still being created. Never publish that gap as idle.
		s.lifecycle.Lock()
		st = s.status()
		s.lifecycle.Unlock()
	}
	writeJSON(w, st)
}

func (s *server) handleStop(w http.ResponseWriter, r *http.Request) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if r.Context().Err() != nil {
		return
	}
	// Never let an old GUI's delayed PID-only stop reach a managed launch.
	q := r.URL.Query()
	pid, err := strconv.Atoi(q.Get("pid"))
	if err != nil || pid <= 0 || q.Get("coreId") == "" {
		writeError(w, http.StatusBadRequest, errors.New("invalid core PID or launch identity"))
		return
	}
	st := s.status()
	if st.CorePID != pid || st.CoreID != q.Get("coreId") {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.stopCoreLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleStart(w http.ResponseWriter, r *http.Request) {
	var req StartRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, errors.New("invalid core start request"))
		return
	}
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if r.Context().Err() != nil {
		return
	}
	// Preflight and POST can straddle another GUI's launch. Never reclaim
	// an unobserved generation, even if its owner has since exited.
	if !s.canStartLocked(req) {
		writeError(w, http.StatusConflict, errors.New("service core already running"))
		return
	}
	peer := peerOf(r.Context())
	if peer.PID <= 0 || req.Nonce == "" {
		writeError(w, http.StatusBadRequest, errors.New("missing GUI or launch identity"))
		return
	}
	owner := peer.monitor.acquire()
	if owner == nil || owner.exited() {
		if owner != nil {
			owner.release()
		}
		writeError(w, http.StatusServiceUnavailable, errors.New("GUI exited or cannot be monitored"))
		return
	}
	if err := s.stopCoreLocked(); err != nil {
		owner.release()
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if r.Context().Err() != nil || owner.exited() {
		owner.release()
		writeError(w, http.StatusServiceUnavailable, errors.New("GUI exited or request canceled"))
		return
	}
	err := s.startCore(req)
	// A bootstrap write failure can leave an unconfirmed process behind.
	if s.core != nil {
		s.owner = owner
		go s.watchOwner(owner, s.coreDone)
	} else {
		owner.release()
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	// Wait until the core answers, so that the app can use it at once.
	c := coreapi.New(s.paths.CoreSocket)
	defer c.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	for {
		if _, err := c.Health(ctx); err == nil {
			break
		}
		s.mu.Lock()
		done := s.coreDone
		s.mu.Unlock()
		select {
		case <-done:
			writeError(w, http.StatusInternalServerError, fmt.Errorf("the core exited: %s", s.status().CoreError))
			return
		case <-ctx.Done():
			err := errors.Join(errors.New("the core did not answer"), s.stopCoreLocked())
			writeError(w, http.StatusGatewayTimeout, err)
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	writeJSON(w, s.status())
}

func (s *server) canStartLocked(req StartRequest) bool {
	st := s.status()
	return !st.CoreRunning || (st.CoreID != "" && st.CoreID == req.PreviousID &&
		s.owner != nil && s.owner.exited())
}

// Reap even when no replacement GUI arrives. The owner pointer fences a
// delayed check from a later launch, including reuse of the same core PID.
func (s *server) watchOwner(owner *launchOwner, done <-chan struct{}) {
	defer owner.release()
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			s.lifecycle.Lock()
			if s.owner == owner {
				s.owner = nil
			}
			s.lifecycle.Unlock()
			return
		case <-t.C:
			s.lifecycle.Lock()
			if s.owner != owner {
				s.lifecycle.Unlock()
				return
			}
			if owner.exited() {
				if err := s.stopCoreLocked(); err != nil {
					log.Printf("service: orphan cleanup: %v", err)
				}
			}
			s.lifecycle.Unlock()
		}
	}
}

func (s *server) handleUpdateStage(w http.ResponseWriter, r *http.Request) {
	if !s.updating.TryLock() {
		writeError(w, http.StatusConflict, errors.New("an update is under way"))
		return
	}
	defer s.updating.Unlock()
	s.staged = nil
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(15 * time.Minute))
	q := r.URL.Query()
	if err := stage(r.Context(), s.paths, q.Get("version"), q.Get("signature"), r.Body); err != nil {
		log.Printf("update: %v", err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	digest, err := stagedDigest(s.paths)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.staged = &digest
	log.Printf("update: version %s staged", q.Get("version"))
	w.WriteHeader(http.StatusNoContent)
}

// handleUpdateApply puts the staged update in place and exits, for the
// system to start the service again: launchd keeps it alive, systemd and
// the service manager restart it when it exits with an error.
func (s *server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if !s.updating.TryLock() {
		writeError(w, http.StatusConflict, errors.New("an update is under way"))
		return
	}
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if sum, err := stagedDigest(s.paths); err != nil || s.staged == nil || *s.staged != sum {
		s.updating.Unlock()
		writeError(w, http.StatusConflict, errors.New("no matching verified update; stage it again"))
		return
	}
	if err := s.stopCoreLocked(); err != nil {
		s.updating.Unlock()
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := apply(s.paths); err != nil {
		s.updating.Unlock()
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	log.Printf("update: applied, restarting")
	w.WriteHeader(http.StatusNoContent)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		os.Exit(exitRestart)
	}()
}

// exitRestart is the status the service exits with to be started again.
const exitRestart = 75

func (s *server) recoverNetwork() {
	err := netlease.Sweep(filepath.Dir(s.paths.CoreSocket))
	s.leasePending.Store(err != nil)
	if err != nil {
		// Keep status and Mixed available. TUN refuses to install on an
		// unresolved journal; neither startup nor exit forgets the debt.
		log.Printf("NETLEASE_CLEANUP_PARTIAL: %v", err)
	}
}

func (s *server) startCore(req StartRequest) error {
	s.recoverNetwork()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	boot := coreapi.Bootstrap{
		Home:          s.paths.Home,
		Socket:        s.paths.CoreSocket,
		PipeSDDL:      coreSDDL,
		LogLevel:      req.LogLevel,
		Mode:          "service",
		OwnerUID:      -1,
		OwnerGID:      -1,
		ExitWithStdin: true,
	}
	line, _ := json.Marshal(boot)
	cmd := exec.Command(exe, "core")
	hideWindow(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out := s.tail.ProcessOutput(s.logFile)
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	s.mu.Lock()
	s.coreKill = cmd.Process.Kill
	s.coreID = req.CoreID()
	s.core, s.coreIn, s.coreDone, s.coreErr = cmd, stdin, done, ""
	s.mu.Unlock()
	go func() {
		err := cmd.Wait()
		// Never publish an idle slot until the old process is gone and its
		// one bounded cleanup attempt has completed. Do not hold s.mu here.
		s.recoverNetwork()
		s.mu.Lock()
		if s.core == cmd {
			msg := "exited"
			if err != nil {
				msg = err.Error()
			}
			if lines := s.tail.Lines(); len(lines) > 0 {
				msg += ": " + lines[len(lines)-1]
			}
			s.coreErr = msg
		}
		s.mu.Unlock()
		close(done)
	}()
	if _, err := stdin.Write(append(line, '\n')); err != nil {
		return errors.Join(err, s.stopCoreLocked())
	}
	return nil
}

// stopCore stops the core: closing its input makes it clean its routes up
// and exit; it is killed if it has not within five seconds.
func (s *server) stopCore() error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	return s.stopCoreLocked()
}

func (s *server) stopCoreLocked() error {
	s.mu.Lock()
	cmd, in, done, kill := s.core, s.coreIn, s.coreDone, s.coreKill
	s.coreIn = nil // only close stdin once, even if a later stop retries Kill
	s.mu.Unlock()
	if cmd == nil {
		return nil
	}
	if in != nil {
		_ = in.Close()
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		err := kill()
		select {
		case <-done:
		case <-time.After(time.Second):
			return errors.Join(fmt.Errorf("core PID %d exit not confirmed", cmd.Process.Pid), err)
		}
	}
	s.mu.Lock()
	s.owner = nil
	s.core, s.coreKill, s.coreDone, s.coreID = nil, nil, nil, ""
	s.mu.Unlock()
	return nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(coreapi.ErrorBody{Message: err.Error()})
}

type peerKey struct{}

// Peer is who is on the other side of a connection to the service.
type Peer struct {
	PID     int
	UID     int
	Known   bool
	monitor *peerMonitor
}

// A keep-alive connection owns one reference. Each launch needs a distinct
// fence and its own reference, which survives RPC cancellation/disconnect.
type peerMonitor struct {
	mu    sync.Mutex
	owner *launchOwner
	refs  int
}

func (m *peerMonitor) acquire() *launchOwner {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refs == 0 {
		return nil
	}
	m.refs++
	return &launchOwner{exited: m.owner.exited, release: m.release}
}

func (m *peerMonitor) release() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refs--
	if m.refs == 0 {
		m.owner.release()
	}
}

func peerOf(ctx context.Context) Peer {
	p, _ := ctx.Value(peerKey{}).(Peer)
	return p
}
