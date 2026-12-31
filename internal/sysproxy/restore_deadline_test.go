package sysproxy

import (
	"context"
	"errors"
	"testing"
)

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
