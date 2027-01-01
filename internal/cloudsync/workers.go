package cloudsync

import (
	"context"
	"errors"
	"sync"

	"github.com/mygo-clash/mygo-clash/internal/webdav"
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

	sem := make(chan struct{}, min(limit, n))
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

// prefetch groups identical object references without bypassing per-path
// validation. Writes go to disjoint step slots; callers consume the batch
// in plan order only after all workers have returned.
func (e *Engine) prefetch(ctx context.Context, steps []step, act action) error {
	type job struct {
		entry Entry
		slots []int
	}
	var jobs []job
	byHash := map[string]int{}
	for i := range steps {
		s := &steps[i]
		if s.act != act || s.data != nil || s.remote == nil || s.remote.Deleted {
			continue
		}
		en := *s.remote
		if !validObject(en) {
			return errors.New("invalid object reference")
		}
		j, ok := byHash[en.Hash]
		if !ok {
			j = len(jobs)
			byHash[en.Hash] = j
			jobs = append(jobs, job{entry: en})
		} else if jobs[j].entry.Size != en.Size {
			return errors.New("inconsistent sizes for the same sync object")
		}
		jobs[j].slots = append(jobs[j].slots, i)
	}
	return runParallel(ctx, e.concurrency(), len(jobs), func(ctx context.Context, i int) error {
		data, err := e.download(ctx, jobs[i].entry)
		if err != nil {
			return err
		}
		for _, idx := range jobs[i].slots {
			steps[idx].data = data
		}
		return nil
	})
}

// Keep the lease until every DELETE has finished. Recheck each reference
// individually, serializing the mutable manifest cache and lease timestamp,
// not the transfers. Loss of ownership, a new revision or a failed request
// stops dispatch; cleanup is best-effort and never changes the sync result.
func (e *Engine) collectObjects(l *heldLease, m Manifest, targets []webdav.Info) {
	var mu sync.Mutex
	check := func(ctx context.Context, name string) error {
		mu.Lock()
		defer mu.Unlock()
		fresh, err := e.fetchManifest(ctx)
		if err != nil {
			return err
		}
		if !fresh.exists || webdav.StrongETag(fresh.etag) == "" || e.checkRevision(fresh) != nil || fresh.m.KeyID != e.Keys.ID || fresh.m.Seq != m.Seq ||
			fresh.m.Writer != m.Writer || !fresh.m.Updated.Equal(m.Updated) {
			return errors.New("manifest changed during cleanup")
		}
		for _, en := range fresh.m.Entries {
			if en.Hash+".bin" == name {
				return errors.New("object became referenced during cleanup")
			}
		}
		return l.check()
	}
	_ = runParallel(l.ctx, e.concurrency(), len(targets), func(ctx context.Context, i int) error {
		info := targets[i]
		if err := check(ctx, info.Name); err != nil {
			return err
		}
		return e.Client.Delete(ctx, e.p("objects", info.Name), info.ETag)
	})
}

// dirRecovery serializes on-demand objects/ directory creation within a batch
// so concurrent ErrNotFound responses do not trigger duplicate MkdirAll storms.
type dirRecovery struct {
	once sync.Once
	err  error
}

func (d *dirRecovery) ensure(ctx context.Context, fn func(context.Context) error) error {
	d.once.Do(func() { d.err = fn(ctx) })
	return d.err
}
