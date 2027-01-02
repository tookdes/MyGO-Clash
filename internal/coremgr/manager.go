// Package coremgr runs the core for the app: it starts it (as a child
// process, or through the service), watches its health, restarts it when it
// dies, and applies configurations to it.
package coremgr

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// Status of the core.
const (
	StatusStopped  = "stopped"
	StatusStarting = "starting"
	StatusRunning  = "running"
	StatusError    = "error"
)

// State describes the core.
type State struct {
	Status      string    `json:"status"`
	Mode        string    `json:"mode"` // sidecar or service
	Error       string    `json:"error,omitempty"`
	PID         int       `json:"pid,omitempty"`
	Version     string    `json:"version,omitempty"`     // the core binary's app version
	CoreVersion string    `json:"coreVersion,omitempty"` // mihomo's
	Privileged  bool      `json:"privileged"`
	StartedAt   time.Time `json:"startedAt,omitzero"`
	Features    int       `json:"features"`
	GatedApply  bool      `json:"-"` // negotiated at startup, never silently downgraded
	Session     uint64    `json:"-"` // local readiness epoch, including in-process switches
	Restarts    int       `json:"restarts"`
}

// Process is a running core.
type Process interface {
	// Done is closed when the core exits, after which Err says why.
	Done() <-chan struct{}
	Err() error
	PID() int
	// Stop stops the core: politely, then by force.
	Stop(ctx context.Context) error
}

// Launcher starts cores.
type Launcher interface {
	Mode() string
	// Start starts a core with the bootstrap and returns once it runs or
	// failed to. A non-nil process on failure still needs cleanup.
	Start(ctx context.Context, boot coreapi.Bootstrap) (Process, error)
}

// Manager keeps a core running.
type Manager struct {
	// Bootstrap returns the bootstrap of a core started by a launcher.
	Bootstrap func(mode string) coreapi.Bootstrap
	// OnState is called on the changes of the core's state.
	OnState func(State)
	// Only configuration and supervision use Control before the first
	// successful apply. Client is reserved for a usable data plane.
	OnReady func(ctx context.Context, c *coreapi.Client)

	lifecycle sync.Mutex // stop, launch and supervisor recovery use one lane
	stopErr   error      // under lifecycle; retained until proc.Done closes
	events    sync.Mutex // publish transitions in commit order, outside mu
	mu        sync.Mutex
	checks    context.Context
	endChecks context.CancelFunc
	launcher  Launcher
	proc      Process
	client    *coreapi.Client
	state     State
	wantRun   bool
	gen       int
	session   uint64
	replay    *coreapi.ApplyRequest // only for managers without OnReady
	restarts  int
	grace     time.Time // bounded health grace during a live configuration change
	cancel    context.CancelFunc
}

// State returns the core's state.
func (m *Manager) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// Control is available as soon as health answers, including after an
// apply failure so the user can fix the profile without a process restart.
func (m *Manager) Control() *coreapi.Client {
	c, _ := m.ControlSession()
	return c
}

// ControlSession captures both the process and readiness generation at
// one linearization point. The session counter alone survives Stop/Start.
func (m *Manager) ControlSession() (*coreapi.Client, uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.wantRun {
		return nil, m.state.Session
	}
	return m.client, m.state.Session
}

// Checks binds a probe to the exact ready instance, not its reusable socket.
func (m *Manager) Checks() (context.Context, *coreapi.Client) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.checks == nil {
		return nil, nil
	}
	return m.checks, m.client
}

// BeginSwitch suspends business calls while the same process replaces the
// active profile or listeners. Its control channel remains available.
func (m *Manager) BeginSwitch(c *coreapi.Client) bool {
	m.events.Lock()
	defer m.events.Unlock()
	m.mu.Lock()
	if c == nil || m.client != c || !m.wantRun || m.state.Status != StatusRunning {
		m.mu.Unlock()
		return false
	}
	m.cancelChecksLocked()
	m.grace = time.Now().Add(3 * time.Minute)
	m.state.Status = StatusStarting
	s := m.state
	m.mu.Unlock()
	if m.OnState != nil {
		m.OnState(s)
	}
	return true
}

// Configured publishes readiness only for the process that received the
// configuration. A rejected initial apply is not a process crash.
func (m *Manager) Configured(c *coreapi.Client, err error) bool {
	m.events.Lock()
	defer m.events.Unlock()
	m.mu.Lock()
	if c == nil || m.client != c || m.proc == nil || !m.wantRun {
		m.mu.Unlock()
		return false
	}
	select {
	case <-m.proc.Done():
		m.mu.Unlock()
		return false
	default:
	}
	m.grace = time.Time{}
	if err != nil {
		m.state.Status, m.state.Error = StatusError, "apply: "+err.Error()
		m.cancelChecksLocked()
	} else {
		m.state.Status, m.state.Error = StatusRunning, ""
		if m.checks == nil {
			m.session++
			m.state.Session = m.session
			m.checks, m.endChecks = context.WithCancel(context.Background())
		}
	}
	s := m.state
	m.mu.Unlock()
	if m.OnState != nil {
		m.OnState(s)
	}
	return true
}

func (m *Manager) cancelChecksLocked() {
	if m.endChecks != nil {
		m.endChecks()
	}
	m.checks, m.endChecks = nil, nil
}

// Client returns a client of the running core, or nil.
func (m *Manager) Client() *coreapi.Client {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.Status != StatusRunning || !m.wantRun {
		return nil
	}
	return m.client
}

// ErrNotRunning is returned when the core is not running.
var ErrNotRunning = errors.New("the core is not running")

// ErrServiceStopPending means replacement could not confirm its own service
// process exited. A later Start may recheck the managed process identity.
var ErrServiceStopPending = errors.New("service restart waiting for owned core to stop")

func (m *Manager) mayRetryServiceStop(l Launcher) bool {
	p, ok := m.proc.(*serviceProc)
	if !ok || (l.Mode() != "service" && l.Mode() != "sidecar") {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.unowned && p.pid > 0 && p.servicePID > 0
}

// Must returns a client of the running core, or ErrNotRunning.
func (m *Manager) Must() (*coreapi.Client, error) {
	if c := m.Client(); c != nil {
		return c, nil
	}
	return nil, ErrNotRunning
}

func (m *Manager) setState(fn func(*State)) {
	m.events.Lock()
	defer m.events.Unlock()
	m.mu.Lock()
	fn(&m.state)
	s := m.state
	m.mu.Unlock()
	if m.OnState != nil {
		m.OnState(s)
	}
}

// Start starts a core with launcher, stopping the one running, and keeps
// it running until Stop.
func (m *Manager) Start(ctx context.Context, launcher Launcher) error {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.stopErr != nil && !exited(m.proc) {
		if _, sidecar := m.proc.(*sidecarProc); sidecar {
			// Retry through the original child handle before canceling its
			// supervisor. Another failed restart must not strand the child.
			if err := m.stopProcess(ctx); err != nil {
				return err
			}
		} else if !m.mayRetryServiceStop(launcher) {
			return m.stopErr
		}
	}
	if err := m.stopLocked(ctx); err != nil {
		if m.mayRetryServiceStop(launcher) {
			return errors.Join(ErrServiceStopPending, err)
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	m.launcher = launcher
	m.wantRun = true
	m.gen++
	gen := m.gen
	m.restarts = 0
	sctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.mu.Unlock()
	launchCtx, stop := context.WithCancel(sctx)
	detach := context.AfterFunc(ctx, stop)
	err := m.launch(launchCtx, gen)
	detach()
	stop()
	if sctx.Err() != nil {
		return context.Canceled
	}
	go m.supervise(sctx, gen)
	return err
}

// launch starts the core of generation gen.
func (m *Manager) launch(ctx context.Context, gen int) error {
	m.mu.Lock()
	launcher := m.launcher
	if gen != m.gen || launcher == nil || !m.wantRun || ctx.Err() != nil {
		m.mu.Unlock()
		return context.Canceled
	}
	m.mu.Unlock()
	m.setState(func(s *State) {
		s.Status, s.Mode, s.Error, s.PID = StatusStarting, launcher.Mode(), "", 0
		s.Privileged, s.Features, s.StartedAt, s.GatedApply = false, 0, time.Time{}, false
	})
	boot := m.Bootstrap(launcher.Mode())
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	proc, err := launcher.Start(sctx, boot)
	m.mu.Lock()
	m.proc = proc
	m.mu.Unlock()
	if err != nil {
		return m.launchFailed(err)
	}
	client := coreapi.New(boot.Socket)
	health, err := waitHealthy(sctx, client, proc)
	if err != nil {
		client.Close()
		return m.launchFailed(err)
	}
	m.mu.Lock()
	if gen != m.gen || !m.wantRun || ctx.Err() != nil {
		m.mu.Unlock()
		client.Close()
		return m.launchFailed(context.Canceled)
	}
	if m.client != nil {
		m.client.Close()
	}
	req := m.replay
	m.mu.Unlock()

	m.setState(func(s *State) {
		// Publish the control client atomically with its privileges. An
		// early settings change must not generate a sidecar configuration.
		m.client, m.grace = client, time.Time{}
		s.Status, s.PID = StatusStarting, proc.PID()
		if s.PID == 0 {
			s.PID = health.PID
		}
		s.Features, s.GatedApply = health.Features, health.ApplyGate != ""
		s.Version, s.CoreVersion = health.Version, health.CoreVersion
		s.Privileged, s.StartedAt = health.Privileged, health.StartedAt
	})
	// Every new core gets a configuration: a fresh one from the app, which
	// carries the latest state of the tailnet node, or else the last one.
	// Allow the API's full two-minute apply budget plus listener and
	// selection verification. Stop still cancels the whole transaction.
	actx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if m.OnReady != nil {
		m.OnReady(actx, client)
		if actx.Err() != nil && m.State().Status == StatusStarting {
			m.Configured(client, actx.Err())
		}
	} else {
		var applyErr error
		if req == nil {
			applyErr = errors.New("no configuration available")
		} else {
			// A replay is a new transaction on a different process.
			fresh := *req
			fresh.Gate = health.ApplyGate
			_, applyErr = client.Apply(actx, fresh)
		}
		m.Configured(client, applyErr)
	}
	return nil
}

func exited(proc Process) bool {
	select {
	case <-proc.Done():
		return true
	default:
		return false
	}
}

// stopProcess runs under lifecycle. A Stop result alone is not proof of exit.
func (m *Manager) stopProcess(parent context.Context) error {
	proc := m.proc
	if proc == nil {
		return nil
	}
	if !exited(proc) {
		ctx, cancel := context.WithTimeout(parent, 6*time.Second)
		err := proc.Stop(ctx)
		cancel()
		if !exited(proc) {
			m.stopErr = errors.Join(fmt.Errorf("core PID %d exit not confirmed", proc.PID()), err)
			return m.stopErr
		}
	}
	m.mu.Lock()
	m.proc, m.stopErr = nil, nil
	m.mu.Unlock()
	return nil
}

func (m *Manager) launchFailed(err error) error {
	p, service := m.proc.(*serviceProc)
	if stopErr := m.stopProcess(context.Background()); stopErr != nil {
		err = errors.Join(err, stopErr)
	}
	m.setState(func(s *State) {
		s.Status, s.Error = StatusError, err.Error()
		if service && p.lostOwnership() {
			m.wantRun = false
		}
		if m.proc != nil {
			s.PID = m.proc.PID()
		}
	})
	return err
}

func waitHealthy(ctx context.Context, c *coreapi.Client, proc Process) (coreapi.Health, error) {
	p, service := proc.(*serviceProc)
	var revoked <-chan struct{}
	if service {
		revoked = p.revoked
	}
	for {
		h, err := c.Health(ctx)
		if err == nil && proc.PID() > 0 && h.PID != proc.PID() {
			err = fmt.Errorf("expected core PID %d, got %d", proc.PID(), h.PID)
		}
		if err == nil && service {
			// A transient status error gets the same bounded startup budget.
			err = p.bindControl(ctx, c)
		}
		if err == nil && !exited(proc) {
			return h, nil
		}
		select {
		case <-revoked:
			return coreapi.Health{}, errors.New("service core ownership lost")
		case <-proc.Done():
			if perr := proc.Err(); perr != nil {
				return coreapi.Health{}, fmt.Errorf("the core exited: %w", perr)
			}
			return coreapi.Health{}, errors.New("the core exited")
		case <-ctx.Done():
			return coreapi.Health{}, fmt.Errorf("the core did not answer: %w", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// supervise restarts the core when it dies, with a growing delay.
func (m *Manager) supervise(ctx context.Context, gen int) {
	m.superviseWithHealth(ctx, gen, (*coreapi.Client).Health)
}

func (m *Manager) superviseWithHealth(ctx context.Context, gen int, probe func(*coreapi.Client, context.Context) (coreapi.Health, error)) {
	// The child handle is ours even if bootstrap failed. A service guard
	// instead needs health or proof of the exact launch before retrying.
	var retryDone <-chan struct{}
	stopFailures := 0
	for {
		m.mu.Lock()
		if gen != m.gen || !m.wantRun || ctx.Err() != nil {
			m.mu.Unlock()
			return
		}
		proc := m.proc
		m.mu.Unlock()
		var done, revoked <-chan struct{}
		if proc != nil {
			done = proc.Done()
		}
		_, sidecar := proc.(*sidecarProc)
		p, service := proc.(*serviceProc)
		if service {
			revoked = p.revoked
		}
		// Allow two prompt cleanup retries, then back off even if the
		// service is reachable but cannot confirm its owned process exited.
		interval := 10 * time.Second << min(max(stopFailures-2, 0), 5)
		health := time.NewTicker(min(interval, 5*time.Minute))
		failures := 0
		var session uint64
		var healthySince time.Time
		wrongCore := false
	watch:
		for {
			select {
			case <-ctx.Done():
				health.Stop()
				return
			case <-done:
				break watch
			case <-revoked:
				break watch
			case <-health.C:
				m.mu.Lock()
				c, started := m.client, m.state.StartedAt
				if session != m.session {
					failures, session = 0, m.session
				}
				m.mu.Unlock()
				if c == nil {
					if proc == nil || sidecar || (retryDone != nil && done == retryDone) || (service && p.verifiedLaunch()) {
						break watch // never started, or retry one bounded Stop per tick
					}
					continue
				}
				hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				h, err := probe(c, hctx)
				cancel()
				if err == nil && proc != nil && ((proc.PID() > 0 && h.PID != proc.PID()) ||
					(!started.IsZero() && !started.Equal(h.StartedAt))) {
					wrongCore = true
					break watch
				}
				if err == nil {
					failures = 0
					if healthySince.IsZero() {
						healthySince = time.Now()
					} else if time.Since(healthySince) >= 2*time.Minute {
						// Reset only on sustained health, not elapsed time in
						// startup, a blocked apply, or an unconfirmed stop.
						m.mu.Lock()
						if gen == m.gen && c == m.client {
							m.restarts = 0
						}
						m.mu.Unlock()
					}
					continue
				}
				healthySince = time.Time{}
				m.mu.Lock()
				changing := m.session != session || time.Now().Before(m.grace)
				m.mu.Unlock()
				if changing {
					failures = 0
					continue
				}
				if failures++; failures >= 3 {
					// Stop only after checking ownership under lifecycle.
					break watch
				}
			}
		}
		health.Stop()
		m.lifecycle.Lock()
		m.mu.Lock()
		if gen != m.gen || !m.wantRun || ctx.Err() != nil || (m.proc != nil && m.proc.Done() != done) {
			m.mu.Unlock()
			m.lifecycle.Unlock()
			return
		}
		if failures >= 3 && (session != m.session || time.Now().Before(m.grace)) {
			m.mu.Unlock()
			m.lifecycle.Unlock()
			continue // a switch won the race with the final probe
		}
		m.cancelChecksLocked()
		client := m.client
		m.client = nil
		m.mu.Unlock()
		if client != nil {
			client.Close()
		}
		if wrongCore && service {
			p.mu.Lock()
			p.revokeLocked()
			p.mu.Unlock()
		}
		// A mismatched endpoint revokes service control, not ownership of
		// our child. Stop the latter via its pipe/handle, never the socket.
		var stopErr error
		if !service || (!wrongCore && !p.lostOwnership()) {
			stopErr = m.stopProcess(ctx)
		}
		// Stop itself can be the first observer of an external stop.
		if service && (wrongCore || p.lostOwnership()) {
			// Neither Stop nor a later Start may claim the replacement.
			// Retain the guard for an explicit launch after confirmed idle.
			m.setState(func(s *State) {
				m.wantRun = false
				s.Status, s.Privileged, s.Error = StatusError, false, "core stopped externally or ownership lost"
			})
			m.lifecycle.Unlock()
			return
		}
		if stopErr != nil {
			stopFailures++
			m.setState(func(s *State) {
				s.Status, s.Error, s.Privileged = StatusError, stopErr.Error(), false
			})
			if client != nil && proc.PID() > 0 {
				retryDone = done
			}
			m.lifecycle.Unlock()
			continue
		}
		reason := "the core stopped"
		if proc != nil && proc.Err() != nil {
			reason = proc.Err().Error()
		}
		retryDone, stopFailures = nil, 0
		m.mu.Lock()
		m.restarts++
		n := m.restarts
		m.mu.Unlock()
		delay := min(time.Second<<min(n-1, 9), 5*time.Minute)
		m.setState(func(s *State) {
			s.Privileged = false
			s.Status, s.Error, s.Restarts, s.PID = StatusError, fmt.Sprintf("%s; restarting in %s", reason, delay), n, 0
		})
		m.lifecycle.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		m.lifecycle.Lock()
		_ = m.launch(ctx, gen)
		m.lifecycle.Unlock()
	}
}

// Stop stops the core.
func (m *Manager) Stop(ctx context.Context) {
	// Interrupt health/configuration before waiting for the launch lane.
	m.mu.Lock()
	m.wantRun = false
	if m.cancel != nil {
		m.cancel()
	}
	m.cancelChecksLocked()
	m.mu.Unlock()
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	m.stopLocked(ctx)
}

func (m *Manager) stopLocked(ctx context.Context) error {
	m.mu.Lock()
	m.wantRun = false
	m.gen++
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	client := m.client
	m.client = nil
	m.cancelChecksLocked()
	m.mu.Unlock()
	if client != nil {
		client.Close()
	}
	err := m.stopProcess(ctx)
	m.setState(func(s *State) {
		*s = State{Status: StatusStopped, Mode: s.Mode}
		if err != nil {
			s.Status, s.Error, s.PID = StatusError, err.Error(), m.proc.PID()
		}
	})
	return err
}

// Restart stops the core and starts it again with the same launcher.
func (m *Manager) Restart(ctx context.Context) error {
	m.mu.Lock()
	l := m.launcher
	m.mu.Unlock()
	if l == nil {
		return ErrNotRunning
	}
	return m.Start(ctx, l)
}

// ErrUnsupportedApply is a local capability check, not an ambiguous RPC failure.
var ErrUnsupportedApply = errors.New("this core does not support priority order or EasyTier; update the service first")

// Apply sends a configuration only to the instance it was prepared for.
func (m *Manager) Apply(ctx context.Context, c *coreapi.Client, req coreapi.ApplyRequest) (coreapi.ApplyResponse, error) {
	if c == nil || c != m.Control() {
		return coreapi.ApplyResponse{}, ErrNotRunning
	}
	if (len(req.Sequences) > 0 || req.EasyTier != nil) && m.State().Features < coreapi.FeatureLevel {
		return coreapi.ApplyResponse{}, ErrUnsupportedApply
	}
	res, err := c.Apply(ctx, req)
	if err != nil {
		return res, err
	}
	m.mu.Lock()
	if m.client != c {
		m.mu.Unlock()
		return res, context.Canceled
	}
	m.rememberForReplay(req)
	m.mu.Unlock()
	return res, nil
}

// Called under mu. The app regenerates the entire request, including the
// profile YAML and credentials, so it needs no retained copy.
func (m *Manager) rememberForReplay(req coreapi.ApplyRequest) {
	if m.OnReady == nil {
		m.replay = &req
	} else {
		m.replay = nil
	}
}
