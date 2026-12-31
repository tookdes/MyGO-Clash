// Package easynet owns EasyTier network access across mihomo reloads.
package easynet

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/secure"
)

const easyTierVersion = "v2.7.2"
const runtimeConfig = "easytier-core.toml"

// External runs the official core as a child process. Each generation owns
// both its child and its CLI poller; neither may outlive a configuration.
type External struct {
	home            string
	resolveBinaries func(context.Context) (string, string, error)
	mixedPort       atomic.Int32 // download route only; changing it must not restart the tunnel
	change          sync.Mutex
	cfg             *coreapi.EasyTierConfig
	cancel          context.CancelFunc
	done            chan struct{}

	mu     sync.RWMutex
	status coreapi.EasyTierStatus
}

// NewExternal is called once per core home. Clear files left by an older
// service or abrupt shutdown, even when EasyTier is now disabled.
func NewExternal(home string) *External {
	e := &External{home: home, status: coreapi.EasyTierStatus{Source: "off", BackendState: "Stopped"}}
	e.resolveBinaries = e.ensureBinaries
	if err := e.clearConfig(); err != nil {
		log.Warnln("[EasyTier] %v", err)
	}
	return e
}

// SetMixedPort supplies the local HTTP proxy for fetching the pinned release.
func (e *External) SetMixedPort(port int) { e.mixedPort.Store(int32(port)) }

func (e *External) clearConfig() error {
	if e.home == "" {
		return errors.New("missing EasyTier home")
	}
	names := []string{runtimeConfig, runtimeConfig + ".tmp"}
	// secure.WriteFileAtomic can be interrupted between writing and renaming.
	entries, err := os.ReadDir(e.home)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasPrefix(entry.Name(), ".tmp-"+runtimeConfig+"-") {
			names = append(names, entry.Name())
		}
	}
	var errs []error
	for _, name := range names {
		if err := os.Remove(filepath.Join(e.home, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove EasyTier runtime config: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (e *External) Close() {
	if err := e.Configure(nil); err != nil {
		log.Warnln("[EasyTier] %v", err)
	}
}

func (e *External) Status() coreapi.EasyTierStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	st := e.status
	st.Peers = slices.Clone(st.Peers)
	for i := range st.Peers {
		st.Peers[i].Routes = slices.Clone(st.Peers[i].Routes)
	}
	st.Routes = slices.Clone(st.Routes)
	return st
}

func (e *External) setStatus(st coreapi.EasyTierStatus) {
	e.mu.Lock()
	e.status = st
	e.mu.Unlock()
}

// Configure validates the new endpoint before replacing a working instance.
func (e *External) Configure(input *coreapi.EasyTierConfig) error {
	e.change.Lock()
	defer e.change.Unlock()
	if input == nil || !input.Enabled || strings.TrimSpace(input.ConfigTOML) == "" {
		input = nil
	} else {
		rpc, err := coreapi.EasyTierRPC(input.RPCPortal)
		if err != nil {
			return err
		}
		cfg := *input
		cfg.RPCPortal = rpc
		input = &cfg
	}
	if input == nil && e.cfg == nil {
		return nil
	}
	if input != nil && e.cfg != nil && reflect.DeepEqual(*e.cfg, *input) {
		// A failed download publishes Stopped just before closing done. Even
		// a retry in that interval must join the old generation and restart.
		e.mu.RLock()
		stopped := e.status.BackendState == "Stopped"
		e.mu.RUnlock()
		if !stopped {
			return nil
		}
	}
	if e.cancel != nil {
		e.cancel()
		<-e.done
		e.cancel, e.done = nil, nil
	}
	e.cfg = nil
	if input == nil {
		e.setStatus(coreapi.EasyTierStatus{Source: "off", BackendState: "Stopped"})
		return e.clearConfig()
	}
	e.cfg = input
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel, e.done = cancel, make(chan struct{})
	e.setStatus(coreapi.EasyTierStatus{Source: "external", BackendState: "Starting"})
	go e.run(ctx, *input, e.done)
	return nil
}

func (e *External) run(ctx context.Context, cfg coreapi.EasyTierConfig, done chan struct{}) {
	defer close(done)
	stopped := func(err error) {
		e.setStatus(coreapi.EasyTierStatus{Source: "external", BackendState: "Stopped", Error: err.Error()})
	}
	for delay := time.Second; ctx.Err() == nil; delay = min(2*delay, 15*time.Second) {
		// Recheck the complete release on every restart, not only Configure.
		corePath, cliPath, err := e.resolveBinaries(ctx)
		if err != nil {
			stopped(err)
			return
		}
		start := time.Now()
		e.setStatus(coreapi.EasyTierStatus{Source: "external", BackendState: "Starting"})
		err = e.runOnce(ctx, corePath, cliPath, cfg)
		if cleanup := e.clearConfig(); cleanup != nil {
			stopped(cleanup)
			return
		}
		if ctx.Err() != nil {
			return
		}
		// A clean exit not requested by Configure also needs a restart.
		message := "EasyTier core exited normally"
		if err != nil {
			message = err.Error()
		}
		e.setStatus(coreapi.EasyTierStatus{Source: "external", BackendState: "Retrying", Error: message})
		if time.Since(start) > time.Minute {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (e *External) runOnce(ctx context.Context, corePath, cliPath string, cfg coreapi.EasyTierConfig) error {
	// Give a useful error for a busy portal. This probe alone cannot prove
	// ownership: a different process could take the port after Close.
	ln, err := net.Listen("tcp", cfg.RPCPortal)
	if err != nil {
		return fmt.Errorf("EasyTier RPC %s unavailable: %w", cfg.RPCPortal, err)
	}
	if err := ln.Close(); err != nil {
		return err
	}
	configPath := filepath.Join(e.home, runtimeConfig)
	if err := secure.WriteFileAtomic(configPath, []byte(cfg.ConfigTOML), 0600); err != nil {
		return fmt.Errorf("write EasyTier config: %w", err)
	}
	// -m selects the local management instance, not the network name or
	// hostname. Pass the matching -n to *every* query, including on restart.
	instance := "mygo-" + rand.Text()
	cmd, err := externalCommand(ctx, corePath, "-c", configPath, "-r", cfg.RPCPortal, "-m", instance)
	if err != nil {
		return err
	}
	cmd.WaitDelay = 2 * time.Second
	r, w := io.Pipe()
	cmd.Stdout, cmd.Stderr = w, w
	logsDone := make(chan struct{})
	go func() {
		defer close(logsDone)
		defer r.Close()
		forwardGuestLog(r)
	}()
	defer func() {
		w.Close()
		<-logsDone
	}()
	release, err := startExternal(cmd)
	if err != nil {
		return fmt.Errorf("start easytier-core: %w", err)
	}
	defer release()
	pollCtx, cancel := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		info, err := InspectConfig(cfg.ConfigTOML)
		e.poll(pollCtx, err == nil && !info.wantsIPv4(), func(ctx context.Context) (coreapi.EasyTierStatus, error) {
			return readCLIStatus(ctx, cliPath, cfg.RPCPortal, instance)
		})
	}()
	err = cmd.Wait()
	cancel()
	<-pollDone
	if err != nil {
		return fmt.Errorf("EasyTier core exited: %w", err)
	}
	return nil
}

func (e *External) poll(ctx context.Context, noIPv4 bool, read func(context.Context) (coreapi.EasyTierStatus, error)) {
	failures := 0
	configPending := true
	// Keep cleanup in this generation's joined poller. A detached timer
	// could delete the NEXT child's configuration after a fast restart.
	deadline := time.Now().Add(30 * time.Second)
	for ctx.Err() == nil {
		job, cancel := context.WithTimeout(ctx, 4*time.Second)
		st, err := read(job)
		cancel()
		if ctx.Err() != nil {
			return
		}
		// Ordinarily the first reply proves the child consumed -c. A
		// broken CLI must not retain secrets for the tunnel's lifetime.
		if configPending && (err == nil || !time.Now().Before(deadline)) {
			if cleanup := e.clearConfig(); cleanup != nil {
				st.Error = cleanup.Error()
				if err != nil {
					err = errors.Join(err, cleanup)
				}
			} else {
				configPending = false
			}
		}
		if err == nil {
			if noIPv4 && st.BackendState == "Waiting" {
				st.BackendState = "Running"
				if !configPending {
					st.Error = ""
				}
			}
			failures = 0
			e.setStatus(st)
		} else if failures++; failures >= 3 {
			// Allow the RPC server to start, but don't show stale peers forever.
			e.setStatus(coreapi.EasyTierStatus{Source: "external", BackendState: "Connecting", Error: err.Error()})
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// The startup TOML dump can contain credentials. Keep event records, not
// the dump or arbitrary continuation lines from malformed input.
func forwardGuestLog(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	inConfig := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.Contains(line, "### TOML ###") {
			inConfig = true
		}
		if inConfig {
			if strings.HasPrefix(line, "----------") {
				inConfig = false
			}
			continue
		}
		if strings.Contains(line, " CORE:") {
			log.Infoln("[EasyTier] %s", line)
		}
	}
	if sc.Err() != nil {
		// A very long log line must not block the child on its stdout pipe.
		_, _ = io.Copy(io.Discard, r)
	}
}

func readCLIStatus(ctx context.Context, cliPath, rpc, instance string) (coreapi.EasyTierStatus, error) {
	query := func(command string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, cliPath, "-p", rpc, "-n", instance, "-o", "json", command)
		hideCLI(cmd)
		cmd.WaitDelay = time.Second
		data, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("easytier-cli %s: %w", command, err)
		}
		return data, nil
	}
	node, err := query("node")
	if err != nil {
		return coreapi.EasyTierStatus{}, err
	}
	peers, routes, peerErr, routeErr := queryPeerRoutes(query)
	if peerErr != nil && routeErr != nil {
		return coreapi.EasyTierStatus{}, errors.Join(peerErr, routeErr)
	}
	st, err := parseCLIStatus(node, peers, routes)
	if missing := errors.Join(peerErr, routeErr); missing != nil && st.Error == "" {
		st.Error = missing.Error()
	}
	return st, err
}
