package cloudsync

import (
	"context"
	"sync"
)

const defaultMaxConcurrency = 4

func (e *Engine) concurrency() int {
	if e.MaxConcurrency <= 0 {
		return defaultMaxConcurrency
	}
	return e.MaxConcurrency
}

// runParallel executes fn(ctx, i) for i in [0, n) with at most limit concurrent
// workers. On the first non-nil error from fn, the batch context is canceled,
// no further items are dispatched, and the first error is returned once all
// active workers finish.
func runParallel(ctx context.Context, limit, n int, fn func(ctx context.Context, i int) error) error {
	if n <= 0 {
		return nil
	}
	if limit <= 1 || n == 1 {
		for i := 0; i < n; i++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := fn(ctx, i); err != nil {
				return err
			}
		}
		return nil
	}

	bctx, cancel := context.WithCancel(ctx)
	defer cancel()

	sem := make(chan struct{}, limit)
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	recordErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
		cancel()
	}

loop:
	for i := 0; i < n; i++ {
		if bctx.Err() != nil {
			break
		}
		select {
		case <-bctx.Done():
			break loop
		case sem <- struct{}{}:
		}
		if bctx.Err() != nil {
			<-sem
			break
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := fn(bctx, idx); err != nil {
				recordErr(err)
			}
		}(i)
	}

	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

// dirRecovery serializes on-demand objects/ directory creation within a batch
// so concurrent ErrNotFound responses do not trigger duplicate MkdirAll storms.
type dirRecovery struct {
	mu   sync.Mutex
	done bool
}

func (d *dirRecovery) ensure(ctx context.Context, fn func(context.Context) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.done {
		return nil
	}
	if err := fn(ctx); err != nil {
		return err
	}
	d.done = true
	return nil
}
