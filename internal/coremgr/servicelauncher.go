package coremgr

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/service"
)

// ServiceLauncher starts the core through the service, with the
// privileges TUN needs. The app then reaches the core through the
// service's socket, which forwards its requests: the bootstrap's socket
// must be the service's.
type ServiceLauncher struct {
	Client interface {
		serviceControl
		StartCore(context.Context, service.StartRequest) (service.Status, error)
	}
}

// Mode implements Launcher.
func (ServiceLauncher) Mode() string { return "service" }

// Start implements Launcher.
func (l ServiceLauncher) Start(ctx context.Context, boot coreapi.Bootstrap) (Process, error) {
	req := service.StartRequest{LogLevel: boot.LogLevel, Nonce: rand.Text()}
	st, err := l.Client.StartCore(ctx, req)
	p := &serviceProc{client: l.Client, done: make(chan struct{}), revoked: make(chan struct{}), coreID: req.CoreID(), pending: true, unowned: true}
	if err == nil {
		if idle, owned := p.observe(st); idle {
			return nil, errors.New("service has no running core")
		} else if !owned {
			err = errors.New("inconsistent service start status")
		}
	}
	if err != nil {
		// A status probe can recover a lost reply only for this exact launch.
		probe, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		st, probeErr := l.Client.Status(probe)
		if probeErr != nil {
			err = errors.Join(err, probeErr)
		} else if idle, owned := p.observe(st); idle {
			return nil, err
		} else if owned {
			err = nil // Manager still checks health and PID before configuring.
		}
	}
	go p.watch()
	return p, err
}

type serviceControl interface {
	Status(context.Context) (service.Status, error)
	StopCoreInstance(context.Context, int, string) error
}

type serviceProc struct {
	client       serviceControl
	coreID       string
	pending      bool // no successful status observation since a lost reply
	pid          int
	servicePID   int
	serviceStart time.Time
	done         chan struct{}
	revoked      chan struct{} // replacement or external stop, not a crash

	mu       sync.Mutex
	control  *coreapi.Client
	unowned  bool
	err      error
	stopping bool
	once     sync.Once
}

// A replacement permanently revokes ownership. Keep the process guard
// until idle, but immediately withdraw access to the reusable socket.
func (p *serviceProc) observe(st service.Status) (idle, owned bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	idle = !st.CoreRunning && st.CorePID == 0 && st.CoreID == ""
	matches := p.coreID != "" && st.CoreID == p.coreID && st.Revision == service.Revision &&
		st.UpdateKey == service.UpdateKey && st.Updates == (service.UpdateKey != "")
	if p.pending {
		p.pending = false
		p.pid, p.servicePID, p.serviceStart = st.CorePID, st.PID, st.StartedAt
		p.unowned = !matches || p.coreID == "" || !st.CoreRunning || st.CorePID <= 0 || st.PID <= 0 || st.StartedAt.IsZero()
	}
	sameService := st.PID == p.servicePID && st.StartedAt.Equal(p.serviceStart)
	owned = !p.unowned && matches && sameService && st.CoreRunning && st.CorePID == p.pid && p.pid > 0
	if !owned {
		if !idle || (!p.unowned && !p.stopping && (!sameService || st.CoreError == "")) {
			p.revokeLocked()
		}
		p.unowned = true
		if p.control != nil {
			p.control.Close()
			p.control = nil
		}
	}
	return idle, owned
}

func (p *serviceProc) lostOwnership() bool {
	select {
	case <-p.revoked:
		return true
	default:
		return false
	}
}

func (p *serviceProc) revokeLocked() {
	p.unowned = true
	if p.revoked != nil && !p.lostOwnership() {
		close(p.revoked)
	}
}

// Health can identify a PID, not a launch. Check the service's own
// generation again before publishing a client or sending configuration.
func (p *serviceProc) bindControl(ctx context.Context, c *coreapi.Client) error {
	st, err := p.client.Status(ctx)
	if err != nil {
		return err
	}
	_, owned := p.observe(st)
	p.mu.Lock()
	defer p.mu.Unlock()
	if !owned || p.unowned {
		return errors.New("service core ownership lost")
	}
	p.control = c
	return nil
}

// watch asks the service about the core until it is gone.
func (p *serviceProc) watch() {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		st, err := p.client.Status(ctx)
		cancel()
		// An unreachable service is not proof of exit. The manager's health
		// checks handle loss of connectivity; keep watching the owned PID.
		if err != nil {
			continue
		}
		if idle, _ := p.observe(st); idle {
			p.mu.Lock()
			stopping := p.stopping
			p.mu.Unlock()
			if stopping {
				p.finish(nil)
				return
			}
			msg := st.CoreError
			if msg == "" {
				msg = "the service's core stopped"
			}
			p.finish(errors.New(msg))
			return
		}
	}
}

func (p *serviceProc) finish(err error) {
	p.once.Do(func() {
		p.mu.Lock()
		p.err = err
		p.mu.Unlock()
		close(p.done)
	})
}

func (p *serviceProc) Done() <-chan struct{} { return p.done }

func (p *serviceProc) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

func (p *serviceProc) PID() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pid
}

func (p *serviceProc) verifiedLaunch() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.unowned && p.coreID != ""
}

func (p *serviceProc) Stop(ctx context.Context) error {
	st, err := p.client.Status(ctx)
	if err != nil {
		return err
	}
	if idle, owned := p.observe(st); !idle {
		if !owned {
			return errors.New("service core ownership unknown")
		}
		p.mu.Lock()
		if p.unowned {
			p.mu.Unlock()
			return errors.New("service core ownership lost")
		}
		p.stopping = true
		p.mu.Unlock()
		err = p.client.StopCoreInstance(ctx, st.CorePID, p.coreID)
		if err != nil {
			return err
		}
		// A PID mismatch is also a successful StopCore (a no-op).
		st, err = p.client.Status(ctx)
		if err != nil {
			return err
		}
		if idle, _ := p.observe(st); !idle {
			return errors.New("service core still running")
		}
	}
	p.finish(nil)
	return nil
}
