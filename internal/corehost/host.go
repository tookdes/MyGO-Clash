// Package corehost runs the core: mihomo, embedded as a library, serving
// its REST API on a private socket, with the app's routes under /mygo and
// the embedded Tailscale node.
//
// The app starts the core as a child process (the sidecar) or asks the
// service to start it with the privileges TUN needs. Either way the
// configuration arrives over the API and is never written to disk.
package corehost

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/metacubex/chi"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/hub/route"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"

	mhttp "github.com/metacubex/http"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/easynet"
	"github.com/mygo-clash/mygo-clash/internal/service/netlease"
	"github.com/mygo-clash/mygo-clash/internal/tailnet"
)

// AppVersion is the version of the app, set by main.
var AppVersion = "dev"

func init() {
	C.Version = MihomoVersion()
}

// MihomoVersion returns the version of the embedded mihomo module.
func MihomoVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, m := range bi.Deps {
			if m.Path == "github.com/metacubex/mihomo" {
				v := m.Version
				if m.Replace != nil && m.Replace.Version != "" {
					v = m.Replace.Version
				}
				if len(v) > 1 && v[0] == 'v' {
					v = v[1:]
				}
				return v
			}
		}
	}
	return C.Version
}

type controller struct {
	Addr    string
	Secret  string
	Origins []string
	Private bool
}

type host struct {
	boot    coreapi.Bootstrap
	started time.Time
	node    *tailnet.Node

	applyMu     sync.Mutex
	blockedBind *bindConflict // guarded by applyMu; just the last rejected socket

	// Shutdown only needs to exclude live listener changes, not downloads,
	// parsing, mesh startup, sequence workers or HTTP response writes.
	executorMu sync.Mutex

	geo                     geoStore
	etExt                   *easynet.External
	etDNS                   meshDNSClient
	sequences               atomic.Pointer[sequenceManager]
	stateMu                 sync.RWMutex // never held during parsing, downloads or network operations
	gate                    string
	gated                   bool // once negotiated, no ungated writes on this core
	rejected                *coreapi.ApplyRejection
	stage                   string
	hash                    string
	appliedAt               time.Time
	receipt                 *coreapi.ApplyResponse // immutable, guarded by stateMu; never retain request credentials
	shareMixed              bool                   // active tailnet forwards to Mixed; guarded by applyMu
	wantTS, wantET, wantTun bool                   // committed requirements, not last observed listener state
	dns                     dnsListeners           // actual owned sockets, guarded by applyMu
	dnsService              resolver.Service       // last committed handler, for socket-only repairs
	tsName                  string
	unregDNS                func()
	ctrl                    controller
	public                  []chi.Route // mihomo routes captured before registering /mygo
	stopTCP                 func()
	controllerDone          <-chan struct{}
	trust                   tunTrust

	life     context.Context
	shutdown context.CancelFunc
}

// Run reads the bootstrap from r and runs the core until it is told to
// stop, receives SIGINT or SIGTERM, or (for a sidecar) r closes.
func Run(r io.Reader) error {
	br := bufio.NewReader(r)
	line, err := br.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return fmt.Errorf("read bootstrap: %w", err)
	}
	var boot coreapi.Bootstrap
	if err := json.Unmarshal(line, &boot); err != nil {
		return fmt.Errorf("parse bootstrap: %w", err)
	}
	return Serve(boot, br)
}

// The embedded executor and sing-tun hooks are process globals. Reusing
// this process for a second host could redirect a live listener's lease.
var coreStarted atomic.Bool

// Serve runs the core with a bootstrap. When boot.ExitWithStdin is set it
// stops once stdin reaches EOF.
func Serve(boot coreapi.Bootstrap, stdin io.Reader) error {
	if boot.Home == "" || boot.Socket == "" {
		return errors.New("bootstrap needs a home and a socket")
	}
	abs, err := filepath.Abs(boot.Home)
	if err != nil {
		return fmt.Errorf("core home: %w", err)
	}
	boot.Home = abs
	var leaseDir string
	if boot.Mode == "service" {
		leaseDir = filepath.Dir(boot.Socket)
	}
	if !coreStarted.CompareAndSwap(false, true) {
		return errors.New("a core host has already been started in this process")
	}
	netlease.Bind(leaseDir)
	if err := os.MkdirAll(boot.Home, 0o700); err != nil {
		return err
	}
	C.SetHomeDir(boot.Home)
	C.SetConfig(filepath.Join(boot.Home, "config.yaml")) // never written; anchors relative paths
	if boot.LogLevel != "" {
		if lvl, ok := log.LogLevelMapping[boot.LogLevel]; ok {
			log.SetLevel(lvl)
		}
	}
	if runtime.GOOS == "windows" && boot.PipeSDDL != "" {
		// mihomo reads the pipe's security descriptor from the environment.
		_ = os.Setenv("LISTEN_NAMEDPIPE_SDDL", boot.PipeSDDL)
	}

	life, shutdown := context.WithCancel(context.Background())
	defer shutdown()
	h := &host{
		gate:     rand.Text(),
		boot:     boot,
		trust:    tunTrust{dir: leaseDir},
		started:  time.Now(),
		node:     tailnet.NewNode(boot.Home),
		etExt:    easynet.NewExternal(boot.Home),
		life:     life,
		shutdown: shutdown,
	}
	go h.autoGeo(life)
	go h.watchSockets(life)
	log.Infoln("[Core] mode=%s home=%s privileged=%t %s", boot.Mode, boot.Home, isPrivileged(), processIdentity())
	// Embed mode keeps the API from replacing the configuration, the
	// binary (upgrade) or the process (restart) behind the app's back.
	route.SetEmbedMode(true)
	route.Register(h.routes)
	// ReCreateServer launches goroutines. Finish logging before the first
	// apply can change Mihomo's unsynchronized global log level.
	log.Infoln("MyGO-Clash core %s (mihomo %s) starting IPC at %s", AppVersion, C.Version, boot.Socket)
	h.startIPC()

	if boot.ExitWithStdin && stdin != nil {
		go func() {
			_, _ = io.Copy(io.Discard, stdin)
			h.shutdown()
			log.Warnln("the app went away; stopping")
		}()
	}
	if boot.OwnerUID >= 0 && os.Geteuid() == 0 {
		go h.chownLoop()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case s := <-sig:
		shutdown()
		log.Warnln("received %v; stopping", s)
	case <-life.Done():
	}
	signal.Stop(sig)
	h.cleanup(executor.Shutdown, h.drain)
	return nil
}

// Keep request deadlines and cancel in-flight downloads on every stop path.
func (h *host) operation(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(h.life, cancel)
	if h.life.Err() != nil {
		cancel()
	}
	return ctx, func() { stop(); cancel() }
}

func (h *host) commitListeners(ctx context.Context, commit func()) error {
	h.executorMu.Lock()
	defer h.executorMu.Unlock()
	// AfterFunc is asynchronous; check the host directly at the commit point.
	if err := h.life.Err(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	commit()
	return nil
}

// The service kills the process after five seconds. Give independent cleanup
// tasks the same deadline, even when a non-cancellable ApplyConfig stalls.
func (h *host) cleanup(shutdown, drain func()) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		wg.Go(func() { h.trust.release(ctx) })
		wg.Go(func() {
			if runtime.GOOS != "windows" {
				_ = os.Remove(h.boot.Socket)
			}
		})
		h.executorMu.Lock()
		shutdown()
		h.executorMu.Unlock()
		h.applyMu.Lock()
		drain()
		h.applyMu.Unlock()
		wg.Wait()
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (h *host) drain() {
	h.dns.closeExcept(dnsListeners{})
	if h.stopTCP != nil {
		h.stopTCP()
	}
	if sm := h.sequences.Swap(nil); sm != nil {
		sm.close()
	}
	if h.unregDNS != nil {
		h.unregDNS()
	}
	h.etDNS.bind(nil)
	h.etExt.Close()
	h.node.Close()
	h.chown()
}

func (h *host) startIPC() {
	cfg := &route.Config{}
	if runtime.GOOS == "windows" {
		cfg.PipeAddr = h.boot.Socket
	} else {
		cfg.UnixAddr = h.boot.Socket
	}
	route.ReCreateServer(cfg)
}

// Defense in depth: never authorize privileged MyGO actions from TCP,
// even if a future dashboard route accidentally includes a private handler.
func privateControl(next mhttp.Handler) mhttp.Handler {
	return mhttp.HandlerFunc(func(w mhttp.ResponseWriter, r *mhttp.Request) {
		addr, _ := r.Context().Value(mhttp.LocalAddrContextKey).(net.Addr)
		if addr == nil || (addr.Network() != "pipe" && addr.Network() != "unix") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *host) routes(r chi.Router) {
	h.public = r.Routes()
	r = r.With(privateControl)
	r.Get(coreapi.PathHealth, h.health)
	r.Post(coreapi.PathApply, h.apply)
	r.Post(coreapi.PathReopenTun, h.reopenTun)
	r.Post(coreapi.PathRepairMixed, h.repairMixed)
	r.Post(coreapi.PathRetryBind, h.retryBind)
	r.Post(coreapi.PathValidate, h.validate)
	r.Patch(coreapi.PathGeneral, h.general)
	r.Post(coreapi.PathGeoUpdate, h.geoUpdate)
	r.Get(coreapi.PathGeoFiles, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		h.applyMu.Lock()
		files := h.geo.files(h.boot.Mode)
		h.applyMu.Unlock()
		writeJSON(w, http.StatusOK, files)
	})
	r.Post(coreapi.PathEasyTierDNS, h.updateEasyTierDNS)
	r.Get(coreapi.PathEasyTier, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		writeJSON(w, http.StatusOK, h.easyTierStatus())
	})
	r.Get(coreapi.PathLogs, streamLogs)
	r.Get(coreapi.PathSequences, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		out := []coreapi.SequenceStatus{}
		if sm := h.sequences.Load(); sm != nil {
			out = sm.status()
		}
		writeJSON(w, http.StatusOK, out)
	})
	r.Post(coreapi.PathSequenceSelect, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		var req struct{ Group, Name string }
		if !readJSON(w, r, &req) {
			return
		}
		sm := h.sequences.Load()
		if sm == nil {
			writeError(w, http.StatusConflict, errors.New("no active configuration"))
			return
		}
		respond(w, sm.selectTemporary(req.Group, req.Name))
	})
	r.Post(coreapi.PathSequenceProbe, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		var req struct {
			Group string `json:"group"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		sm := h.sequences.Load()
		if sm == nil {
			writeError(w, http.StatusConflict, errors.New("no active configuration"))
			return
		}
		respond(w, sm.probe(req.Group))
	})
	r.Post(coreapi.PathRulesDisable, h.rulesDisable)
	r.Post(coreapi.PathRulesMatch, h.rulesMatch)
	r.Post(coreapi.PathShutdown, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		w.WriteHeader(http.StatusNoContent)
		if f, ok := w.(mhttp.Flusher); ok {
			f.Flush()
		}
		h.shutdown()
	})
	r.Get(coreapi.PathTSStatus, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		writeJSON(w, http.StatusOK, h.node.Status())
	})
	r.Get(coreapi.PathTSStateExport, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		writeJSON(w, http.StatusOK, h.node.State())
	})
	r.Get(coreapi.PathTSWatch, h.tailscaleWatch)
	r.Post(coreapi.PathTSLogin, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		var req coreapi.TailscaleLogin
		if !readJSON(w, r, &req) {
			return
		}
		respond(w, h.node.Login(r.Context(), req.AuthKey))
	})
	r.Post(coreapi.PathTSLogout, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		respond(w, h.node.Logout(r.Context()))
	})
	r.Post(coreapi.PathTSPrefs, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		var req coreapi.TailscalePrefs
		if !readJSON(w, r, &req) {
			return
		}
		respond(w, h.node.SetPrefs(r.Context(), req))
	})
	r.Post(coreapi.PathTSPing, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		var req coreapi.TailscalePing
		if !readJSON(w, r, &req) {
			return
		}
		res, err := h.node.Ping(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	r.Post(coreapi.PathGeoIP, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		var req coreapi.GeoIPQuery
		if !readJSON(w, r, &req) {
			return
		}
		writeJSON(w, http.StatusOK, coreapi.GeoIPResult{Codes: lookupCountries(req.IPs)})
	})
	r.Post(coreapi.PathTSPost, func(w mhttp.ResponseWriter, r *mhttp.Request) {
		var req coreapi.TailscalePost
		if !readJSON(w, r, &req) {
			return
		}
		status, err := h.node.Post(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"status": status})
	})
}

func (h *host) setStage(stage string) {
	h.stateMu.Lock()
	h.stage = stage
	h.stateMu.Unlock()
}

func (h *host) health(w mhttp.ResponseWriter, r *mhttp.Request) {
	id := r.URL.Query().Get("apply")
	h.stateMu.RLock()
	hash, at, stage, gate := h.hash, h.appliedAt, h.stage, h.gate
	var rejected *coreapi.ApplyRejection
	if id != "" && stage == "" && h.rejected != nil && h.rejected.ID == id {
		rejected = h.rejected
	}
	var receipt *coreapi.ApplyResponse
	if id != "" && h.receipt != nil && h.receipt.ID == id && stage == "" {
		receipt = h.receipt
	}
	h.stateMu.RUnlock()
	writeJSON(w, http.StatusOK, coreapi.Health{
		ApplyGate:   gate,
		Rejected:    rejected,
		Receipt:     receipt,
		Features:    coreapi.FeatureLevel,
		Stage:       stage,
		Version:     AppVersion,
		CoreVersion: C.Version,
		PID:         os.Getpid(),
		StartedAt:   h.started,
		Mode:        h.boot.Mode,
		Privileged:  isPrivileged(),
		ConfigHash:  hash,
		AppliedAt:   at,
		Home:        h.boot.Home,
	})
}

func (h *host) apply(w mhttp.ResponseWriter, r *mhttp.Request) {
	var req coreapi.ApplyRequest
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.ID) > 64 {
		writeError(w, http.StatusBadRequest, errors.New("invalid apply ID"))
		return
	}
	h.applyMu.Lock()
	defer h.applyMu.Unlock()

	if !h.claimApply(req) {
		// A different transaction may have committed. This is NOT proof
		// that the caller's previous configuration is still running.
		writeJSON(w, http.StatusConflict, coreapi.ErrorBody{ClaimLostID: req.ID, Message: "configuration transaction superseded"})
		return
	}
	ctx, cancel := h.operation(r.Context())
	defer cancel()
	defer h.setStage("")
	h.blockedBind = nil
	reject := func(status int, err error) {
		h.recordRejection(req.ID, status, false)
		writeJSON(w, status, coreapi.ErrorBody{Message: err.Error(), RejectedID: req.ID})
	}
	if err := ctx.Err(); err != nil {
		reject(http.StatusRequestTimeout, err)
		return
	}
	plan, err := h.geo.prepare(ctx, h.boot.Mode, req.Config)
	if err != nil {
		log.Errorln("[Core] apply: %v", err)
		reject(http.StatusFailedDependency, err)
		return
	}
	h.setStage("parse")
	cfg, err := executor.ParseWithBytes([]byte(req.Config))
	if err != nil {
		reject(http.StatusBadRequest, err)
		return
	}
	// Abort owns the candidate until the executor crosses the commit
	// point. No cancellation or error after that can close live resources.
	candidate := cfg
	defer func() {
		if candidate != nil {
			closeCandidate(candidate)
		}
	}()
	next := new(sequenceManager)
	if err := next.bind(cfg, req.Sequences); err != nil {
		reject(http.StatusUnprocessableEntity, err)
		return
	}
	if err := ctx.Err(); err != nil {
		reject(http.StatusRequestTimeout, err)
		return
	}
	h.setStage("networks")
	if err := validateEasyTier(req.EasyTier); err != nil {
		reject(http.StatusUnprocessableEntity, err)
		return
	}
	// Reserve the actual sockets before touching the live configuration.
	// Include them in proxy preflight so a new DNS/controller port cannot
	// silently displace the requested Mixed listener in the same apply.
	c := dashboardConfig(cfg.Controller)
	h.setStage("preflight")
	control, err := h.prepareTCP(ctx, c)
	if err != nil {
		h.rejectBind(w, req.ID, &bindConflict{network: "tcp", address: c.Addr, err: fmt.Errorf("controller TCP: %w", err)})
		return
	}
	defer func() {
		if control != nil {
			_ = control.Close()
		}
	}()
	pending, err := h.dns.prepare(ctx, cfg.DNS)
	if err != nil {
		h.rejectBind(w, req.ID, err)
		return
	}
	defer func() { pending.closeExcept(h.dns) }()
	if err := preflightListeners(ctx, cfg, listener.GetPorts()); err != nil {
		h.rejectBind(w, req.ID, err)
		return
	}
	next.inherit(h.sequences.Load(), req.Config)
	if err := ctx.Err(); err != nil {
		reject(http.StatusRequestTimeout, err)
		return
	}
	var warnings []string
	// Automatic iptables management belongs to the host administrator.
	// The embedded executor calls os.Exit on any error, even without TUN.
	if runtime.GOOS == "linux" && cfg.IPTables != nil && cfg.IPTables.Enable {
		cfg.IPTables.Enable = false
		warnings = append(warnings, "Ignoring automatic iptables changes from the profile; manage the firewall separately")
	}
	var res coreapi.ApplyResponse
	err = h.commitListeners(ctx, func() {
		candidate = nil
		h.beginCommit()
		h.bindTailscale(cfg, req.Tailscale)
		var peers *coreapi.EasyTierDNS
		if req.EasyTier != nil {
			peers = req.EasyTier.DNS
		}
		h.etDNS.bind(peers)
		h.setStage("listeners")
		// Keep mihomo's resolver and TUN DNS service, but own the public
		// sockets: ReCreateServer caches the address before either bind.
		cfg.DNS.Listen = ""
		executor.ApplyConfig(cfg, true)
		h.setStage("verify")
		if err := h.publishDNS(pending, resolver.DefaultService); err != nil {
			warnings = append(warnings, err.Error())
		}
		if err := h.updateTCP(c, control); err != nil {
			warnings = append(warnings, "controller: "+err.Error())
		}
		control = nil
		// A working TUN can already receive traffic while a stalled Mixed
		// handshake retries. Do not make its new groups wait for that.
		if h.life.Err() == nil && listener.GetTunConf().Enable {
			next.start()
		}
		ports := listener.GetPorts()
		warnings = append(warnings, secondaryWarnings(cfg.General, ports)...)
		// A lost caller must not cancel post-commit verification.
		res = h.liveListeners().verify(h.life, cfg.General.MixedPort)
	})
	if err != nil {
		reject(http.StatusRequestTimeout, err)
		return
	}
	h.setStage("finalize")
	if h.life.Err() != nil {
		// ApplyConfig took ownership; shutdown is already underway. The
		// early TUN workers have not yet been published for drain().
		next.close()
		writeError(w, http.StatusRequestTimeout, h.life.Err())
		return
	}
	warnings = append(warnings, providerWarnings(cfg)...)
	if old := h.sequences.Swap(next); old != nil {
		old.close()
	}
	startSequences(next, &res)
	ts, mesh := req.Tailscale, req.EasyTier
	h.wantTS, h.wantET, h.wantTun = ts != nil && ts.Enabled, mesh != nil && mesh.Enabled && mesh.External, cfg.General.Tun.Enable
	h.shareMixed = h.wantTS && ts.ShareProxyPort != 0 && ts.ShareProxyTarget != ""
	h.etExt.SetMixedPort(verifiedMixed(&res))
	allowTS, allowET := meshReady(&res, h.wantTun, h.shareMixed)
	res.MeshPaused = h.wantTS && !allowTS || h.wantET && !allowET
	if !allowTS {
		ts = nil
	}
	if !allowET {
		mesh = nil
	}
	if err := h.node.Configure(ts); err != nil {
		warnings = append(warnings, "tailscale: "+err.Error())
	}
	if err := h.bindEasyTier(mesh); err != nil {
		warnings = append(warnings, "EasyTier: "+err.Error())
	}
	h.geo.commit(plan)

	res.ID, res.Warnings, res.Mode = req.ID, warnings, tunnel.Mode().String()
	h.recordApply(req.Config, &res)
	writeJSON(w, http.StatusOK, res)
}

// Publish the final result before writing to the pipe. The caller may have
// timed out while mihomo was already inside its non-cancellable commit.
func (h *host) recordApply(raw string, res *coreapi.ApplyResponse) {
	sum := sha256.Sum256([]byte(raw))
	res.ConfigHash = hex.EncodeToString(sum[:])
	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	h.hash, h.appliedAt = res.ConfigHash, time.Now()
	res.AppliedAt = h.appliedAt
	if res.TunState != nil {
		res.TunState.Revision = coreapi.RuleRevision{ConfigHash: h.hash, AppliedAt: h.appliedAt}
	}
	h.receipt, h.stage = res, ""
}

// bindTailscale swaps the placeholder outbound of the tailnet, a reject
// proxy, for the node's adapter, and points ts:// name servers at the node.
// A placeholder left unswapped rejects, so tailnet traffic never leaks.
func (h *host) bindTailscale(cfg *config.Config, ts *coreapi.TailscaleConfig) {
	name := ""
	if ts != nil && ts.Enabled {
		name = ts.ProxyName
	}
	if name != h.tsName && h.unregDNS != nil {
		h.unregDNS()
		h.unregDNS = nil
	}
	h.tsName = name
	if name == "" {
		return
	}
	p, ok := cfg.Proxies[name].(*adapter.Proxy)
	if !ok || p.Type() != C.Reject {
		log.Warnln("[Tailscale] the configuration has no placeholder %q", name)
		return
	}
	_ = p.ProxyAdapter.Close()
	p.ProxyAdapter = tailnet.NewAdapter(h.node, name)
	if h.unregDNS == nil {
		h.unregDNS = dns.RegisterTailscaleDnsClient(name, tailnet.DNSClient{Name: name, Node: h.node})
	}
}

func startSequences(sm *sequenceManager, res *coreapi.ApplyResponse) {
	if sm != nil && (verifiedMixed(res) != 0 || res.TunEnabled != nil && *res.TunEnabled) {
		// start is idempotent. Never close the current manager on an outage:
		// close permanently retires its groups and discards their providers.
		sm.start()
	}
}

// A second tunnel still requires the requested Clash TUN to be up. An
// owned TUN can carry traffic without Mixed, but not tailnet proxy shares.
func meshReady(res *coreapi.ApplyResponse, wantTun, share bool) (ts, et bool) {
	tun := res.TunEnabled != nil && *res.TunEnabled
	mixed := verifiedMixed(res) != 0
	ready := tun == wantTun && (mixed || tun && res.TunState != nil)
	return ready && (mixed || !share), ready
}

func validateEasyTier(et *coreapi.EasyTierConfig) error {
	if et == nil || !et.Enabled || !et.External {
		return nil
	}
	info, err := easynet.InspectConfig(et.ConfigTOML)
	if err != nil {
		return err
	}
	if info.NeedsTUN() && !isPrivileged() {
		return errors.New("EasyTier TUN requires the privileged service")
	}
	_, err = coreapi.EasyTierRPC(et.RPCPortal)
	return err
}

func (h *host) bindEasyTier(et *coreapi.EasyTierConfig) error {
	if et != nil && et.Enabled && et.External {
		return h.etExt.Configure(et)
	}
	return h.etExt.Configure(nil)
}

// easyTierStatus returns the external EasyTier core's status.
func (h *host) easyTierStatus() coreapi.EasyTierStatus {
	return h.etExt.Status()
}

func closeCandidate(cfg *config.Config) {
	for _, p := range cfg.Proxies {
		_ = p.Close()
	}
	for _, p := range cfg.Providers {
		if c, ok := p.(io.Closer); ok {
			_ = c.Close()
		}
	}
	for _, p := range cfg.RuleProviders {
		if c, ok := p.(io.Closer); ok {
			_ = c.Close()
		}
	}
}

func (h *host) validate(w mhttp.ResponseWriter, r *mhttp.Request) {
	var req coreapi.ValidateRequest
	if !readJSON(w, r, &req) {
		return
	}
	h.applyMu.Lock()
	defer h.applyMu.Unlock()
	ctx, cancel := h.operation(r.Context())
	defer cancel()
	if _, err := h.geo.prepare(ctx, h.boot.Mode, req.Config); err != nil {
		writeError(w, http.StatusFailedDependency, err)
		return
	}
	cfg, err := executor.ParseWithBytes([]byte(req.Config))
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	// Parsing made proxies and providers; close them now rather than at
	// the next garbage collection.
	closeCandidate(cfg)
	w.WriteHeader(http.StatusNoContent)
}

func (h *host) general(w mhttp.ResponseWriter, r *mhttp.Request) {
	var req coreapi.GeneralPatch
	if !readJSON(w, r, &req) {
		return
	}
	var m tunnel.TunnelMode
	if req.Mode != "" {
		if err := m.UnmarshalText([]byte(req.Mode)); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	lvl, ok := log.LogLevelMapping[req.LogLevel]
	if req.LogLevel != "" && !ok {
		writeError(w, http.StatusBadRequest, fmt.Errorf("unknown log level %q", req.LogLevel))
		return
	}
	h.applyMu.Lock()
	defer h.applyMu.Unlock()
	if err := r.Context().Err(); err != nil {
		writeError(w, http.StatusRequestTimeout, err)
		return
	}
	if req.Mode != "" {
		tunnel.SetMode(m)
		log.Infoln("mode is now %s", m)
	}
	if req.LogLevel != "" {
		log.SetLevel(lvl)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *host) geoUpdate(w mhttp.ResponseWriter, r *mhttp.Request) {
	if !h.applyMu.TryLock() {
		writeError(w, http.StatusConflict, errors.New("configuration or database update in progress"))
		return
	}
	defer h.applyMu.Unlock()
	ctx, cancel := h.operation(r.Context())
	defer cancel()
	if err := h.geo.update(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *host) rulesDisable(w mhttp.ResponseWriter, r *mhttp.Request) {
	var req coreapi.RuleChange
	if !readJSON(w, r, &req) {
		return
	}
	if !h.applyMu.TryLock() {
		writeError(w, http.StatusConflict, errors.New("configuration is changing; refresh rules"))
		return
	}
	defer h.applyMu.Unlock()
	if h.hash == "" || h.hash != req.Revision.ConfigHash || !h.appliedAt.Equal(req.Revision.AppliedAt) {
		writeError(w, http.StatusConflict, errors.New("rule list changed; refresh rules"))
		return
	}
	rules := tunnel.Rules()
	// Validate the entire edit before mutating even one rule.
	for i := range req.Disabled {
		if i < 0 || i >= len(rules) {
			writeError(w, http.StatusBadRequest, errors.New("invalid rule index"))
			return
		}
		if _, ok := rules[i].(C.RuleWrapper); !ok {
			writeError(w, http.StatusBadRequest, errors.New("rule cannot be disabled"))
			return
		}
	}
	if r.Context().Err() != nil {
		return
	}
	for i, off := range req.Disabled {
		rules[i].(C.RuleWrapper).SetDisabled(off)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *host) tailscaleWatch(w mhttp.ResponseWriter, r *mhttp.Request) {
	ch, stop := h.node.Watch()
	defer stop()
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(mhttp.Flusher)
	enc := json.NewEncoder(w)
	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			if enc.Encode(e) != nil {
				return
			}
		case <-keepalive.C:
			if _, err := w.Write([]byte("\n")); err != nil {
				return
			}
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
}

// chownLoop gives the files a root core writes in its home back to the
// user it runs for.
func (h *host) chownLoop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-h.life.Done():
			return
		case <-t.C:
			h.chown()
		}
	}
}

func (h *host) chown() {
	if h.boot.OwnerUID < 0 || runtime.GOOS == "windows" || os.Geteuid() != 0 {
		return
	}
	_ = filepath.WalkDir(h.boot.Home, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		_ = os.Lchown(p, h.boot.OwnerUID, h.boot.OwnerGID)
		return nil
	})
}

func readJSON(w mhttp.ResponseWriter, r *mhttp.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(v); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, err)
		return false
	}
	return true
}

func respond(w mhttp.ResponseWriter, err error) {
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, tailnet.ErrOff) {
			code = http.StatusConflict
		}
		writeError(w, code, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w mhttp.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w mhttp.ResponseWriter, code int, err error) {
	writeJSON(w, code, coreapi.ErrorBody{Message: err.Error()})
}
