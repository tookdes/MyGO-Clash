package app

import (
	"context"
	"sync"
	"time"
)

// hub fans a stream out to subscribers. It runs one upstream (a connection
// to the core) while anyone listens, restarting it when it breaks, and
// stops it when the last subscriber leaves.
type hub[T any] struct {
	run func(ctx context.Context, emit func(T)) error

	mu         sync.Mutex
	subs       map[int]chan T
	next       int
	foreground chan struct{} // closed on transition from background to visible
	background int
	cancel     context.CancelFunc
	last       T
	hasLast    bool
}

func newHub[T any](run func(ctx context.Context, emit func(T)) error) *hub[T] {
	return &hub[T]{run: run, subs: map[int]chan T{}}
}

// Subscribe returns a channel of the stream's values, starting with the
// last one, and a function that ends the subscription.
func (h *hub[T]) Subscribe() (<-chan T, func()) {
	return h.subscribe(16)
}

// A single slot is a latest-only mailbox for UI snapshots. Event streams
// and usage accounting retain their normal FIFO delivery.
func (h *hub[T]) subscribe(size int) (<-chan T, func()) {
	return h.listen(size, false)
}

func (h *hub[T]) subscribeBackground() (<-chan T, func()) { return h.listen(16, true) }
func (h *hub[T]) hasForeground() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs) > h.background
}

// A slow accounting interval must not delay the first snapshot when a
// window opens. Observe the state and arm the wakeup under the same lock.
func (h *hub[T]) nextPoll() (time.Duration, <-chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) > h.background {
		return time.Second, nil
	}
	if h.foreground == nil {
		h.foreground = make(chan struct{})
	}
	return 5 * time.Second, h.foreground
}

func (h *hub[T]) listen(size int, background bool) (<-chan T, func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := make(chan T, size)
	id := h.next
	h.next++
	h.subs[id] = ch
	if background {
		h.background++
	} else if h.foreground != nil {
		close(h.foreground)
		h.foreground = nil
	}
	if h.hasLast {
		ch <- h.last
	}
	if h.cancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		h.cancel = cancel
		go h.loop(ctx)
	}
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, ok := h.subs[id]; !ok {
			return
		}
		delete(h.subs, id)
		if background {
			h.background--
		}
		close(ch) // sends happen under the lock too
		if len(h.subs) == 0 && h.cancel != nil {
			h.cancel()
			h.cancel = nil
			var zero T
			h.last, h.hasLast = zero, false
		}
	}
}

// Last returns the last value and whether there is one.
func (h *hub[T]) Last() (T, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.last, h.hasLast
}

func (h *hub[T]) loop(ctx context.Context) {
	for ctx.Err() == nil {
		_ = h.run(ctx, func(v T) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if ctx.Err() != nil {
				return // a previous upstream finished after restart or unsubscribe
			}
			h.last, h.hasLast = v, true
			for _, ch := range h.subs {
				if cap(ch) == 1 {
					select {
					case <-ch:
					default:
					}
				}
				select {
				case ch <- v:
				default: // a slow subscriber skips a value
				}
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// pump sends the values of a subscription to send until ctx ends or send
// fails (the page stopped listening).
func pump[T any](ctx context.Context, h *hub[T], send func(T) error) error {
	ch, stop := h.Subscribe()
	defer stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case v, ok := <-ch:
			if !ok {
				return nil
			}
			if err := send(v); err != nil {
				return nil
			}
		}
	}
}

// restart reconnects the upstream, for a change of what it asks for.
func (h *hub[T]) restart() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cancel == nil {
		return
	}
	h.cancel()
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go h.loop(ctx)
}
