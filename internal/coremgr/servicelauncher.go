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
	Client *service.Client
}

// Mode implements Launcher.
func (ServiceLauncher) Mode() string { return "service" }

// Start implements Launcher.
func (l ServiceLauncher) Start(ctx context.Context, boot coreapi.Bootstrap) (Process, error) {
	st, err := l.Client.StartCore(ctx, service.StartRequest{LogLevel: boot.LogLevel})
	if err != nil {
		return nil, err
	}
	if !st.CoreRunning || st.CorePID <= 0 {
		return nil, errors.New("service has no running core")
	}
	p := &serviceProc{client: l.Client, pid: st.CorePID, done: make(chan struct{})}
	go p.watch()
	return p, nil
}

type serviceProc struct {
	client interface {
		Status(context.Context) (service.Status, error)
		StopCore(context.Context, int) error
	}
	pid  int
	done chan struct{}

	mu       sync.Mutex
	err      error
	stopping bool
	once     sync.Once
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
		if err == nil && (!st.CoreRunning || st.CorePID != p.pid) {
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
	if err := p.client.StopCore(ctx, p.pid); err != nil {
		return err
	}
	p.finish(nil)
	return nil
}
