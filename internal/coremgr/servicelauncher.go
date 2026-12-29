package coremgr

import (
	"context"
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
	st, err := l.Client.StartCore(ctx, service.StartRequest{LogLevel: boot.LogLevel})
	if err == nil && !st.CoreRunning && st.CorePID == 0 {
		return nil, errors.New("service has no running core")
	}
	if err != nil || !st.CoreRunning || st.CorePID <= 0 {
		if err == nil {
			err = errors.New("inconsistent service start status")
		}
		// Start may have succeeded even if its response was lost. A status
		// snapshot cannot establish ownership, so don't stop the observed PID.
		probe, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		st, probeErr := l.Client.Status(probe)
		if probeErr == nil && !st.CoreRunning && st.CorePID == 0 {
			return nil, err
		}
		p := &serviceProc{client: l.Client, unowned: true, done: make(chan struct{})}
		if probeErr == nil {
			p.pid = st.CorePID
		}
		go p.watch()
		return p, errors.Join(err, probeErr)
	}
	p := &serviceProc{client: l.Client, pid: st.CorePID, servicePID: st.PID, serviceStart: st.StartedAt, done: make(chan struct{})}
	go p.watch()
	return p, nil
}

type serviceControl interface {
	Status(context.Context) (service.Status, error)
	StopCore(context.Context, int) error
}

type serviceProc struct {
	client       serviceControl
	pid          int
	servicePID   int
	serviceStart time.Time
	done         chan struct{}

	mu       sync.Mutex
	unowned  bool
	err      error
	stopping bool
	once     sync.Once
}

// StartCore stops any incumbent. A replacement therefore revokes ownership
// permanently but must keep blocking launches until the service is idle.
func (p *serviceProc) observe(st service.Status) (idle, owned bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	idle = !st.CoreRunning && st.CorePID == 0
	if idle || st.PID != p.servicePID || !st.StartedAt.Equal(p.serviceStart) || (st.CorePID > 0 && st.CorePID != p.pid) {
		p.unowned = true
	}
	return idle, !p.unowned && st.CoreRunning && st.CorePID == p.pid && p.pid > 0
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

func (p *serviceProc) PID() int { return p.pid }

func (p *serviceProc) Stop(ctx context.Context) error {
	p.mu.Lock()
	p.stopping = true
	p.mu.Unlock()
	st, err := p.client.Status(ctx)
	if err != nil {
		return err
	}
	if idle, owned := p.observe(st); !idle {
		if !owned {
			return errors.New("service core ownership unknown")
		}
		if err := p.client.StopCore(ctx, p.pid); err != nil {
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
