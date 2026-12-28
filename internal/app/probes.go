package app

import (
	"context"
	"fmt"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
)

// A probe captures both the port that was actually applied and the lifetime
// of its core. An empty proxy would silently turn a proxy test into a direct
// connection. Never infer readiness from a configured port or an elapsed time.
type probeSession struct {
	ctx    context.Context
	client *coreapi.Client
	proxy  string
}

func (a *App) probe() *probeSession {
	if a == nil || a.core == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, client := a.core.Checks()
	if ctx == nil || client == nil || !a.state.Ready || a.state.MixedPort <= 0 {
		return nil
	}
	return &probeSession{ctx, client, fmt.Sprintf("http://127.0.0.1:%d", a.state.MixedPort)}
}

// Bound service calls to both the caller and the current core.
func (a *App) probeContext(parent context.Context) (*probeSession, context.Context, context.CancelFunc, error) {
	p := a.probe()
	if p == nil {
		return nil, nil, nil, coremgr.ErrNotRunning
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(p.ctx, cancel)
	if p.ctx.Err() != nil {
		cancel()
	}
	return p, ctx, func() { stop(); cancel() }, nil
}
