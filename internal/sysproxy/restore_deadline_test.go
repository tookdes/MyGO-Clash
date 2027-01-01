package sysproxy

import (
	"context"
	"errors"
	"maps"
	"testing"
	"time"
)

func TestDesktopRestoreInheritsQuitDeadline(t *testing.T) {
	for _, desktop := range []string{"GNOME", "KDE"} {
		t.Run(desktop, func(t *testing.T) {
			l, b, data := fakeDesktop(t, desktop)
			original := maps.Clone(data)
			if err := l.Set(Proxy{Enabled: true, Host: "localhost", Port: 7897}); err != nil {
				t.Fatal(err)
			}
			active := maps.Clone(data)
			deadline := time.Now().Add(time.Second)
			quit, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			run := b.run
			b.run = func(ctx context.Context, tool string, args ...string) (string, error) {
				if d, ok := ctx.Deadline(); !ok || d.After(deadline) {
					t.Fatalf("%s ignored quit deadline: %v", tool, d)
				}
				cancel() // quit budget expires during the first command
				return run(ctx, tool, args...)
			}
			if err := l.Restore(quit); !errors.Is(err, context.Canceled) || !maps.Equal(active, data) {
				t.Fatal("wrote despite canceled quit", err, data)
			}
			b.run = run
			if err := l.Restore(t.Context()); err != nil || !maps.Equal(original, data) {
				t.Fatal("lost pending restore", err, data)
			}
		})
	}
}

func TestRestoreSharesQuitDeadline(t *testing.T) {
	l, b := fakeLease(t)
	if err := l.Set(Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}); err != nil {
		t.Fatal(err)
	}
	writes := b.writes
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := l.Restore(ctx); !errors.Is(err, context.Canceled) || b.writes != writes {
		t.Fatal(err, b.writes)
	}
	if changes, err := l.load(); err != nil || len(changes) == 0 {
		t.Fatal("lost pending backup", err)
	}
	if err := l.Restore(t.Context()); err != nil || b.writes <= writes {
		t.Fatal(err, b.writes)
	}
}
