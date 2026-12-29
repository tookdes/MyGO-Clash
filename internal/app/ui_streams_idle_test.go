package app

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/egoist/mygo/ui"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func idleHub[T any]() *hub[T] {
	return newHub(func(ctx context.Context, emit func(T)) error {
		<-ctx.Done()
		return ctx.Err()
	})
}

func TestHiddenWindowReleasesStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &App{ctx: t.Context(), traffic: idleHub[coreapi.Traffic](), memory: idleHub[coreapi.Memory](), conns: idleHub[coreapi.Connections]()}
		_, end := a.conns.subscribeBackground()
		defer end()
		m := newMainUI(a)
		m.connPage.started = true
		tt := ui.NewTester(func() { m.watchWindowStreams(ui.Current()) }, 320, 180)
		tt.Frame()
		check := func(visible bool) {
			t.Helper()
			synctest.Wait()
			if a.traffic.hasForeground() != visible || a.memory.hasForeground() != visible || a.conns.hasForeground() != visible {
				t.Fatalf("wrong consumers, visible=%t", visible)
			}
			a.conns.mu.Lock()
			defer a.conns.mu.Unlock()
			want := 1 // background accounting
			if visible {
				want++
			}
			if a.conns.cancel == nil || a.conns.background != 1 || len(a.conns.subs) != want {
				t.Fatal("lost accounting or retained an extra subscriber")
			}
		}
		for range 100 {
			check(true)
			m.connList = []coreapi.Connection{{ID: "pending"}}
			m.connPage.accept(coreapi.Connections{Connections: m.connList})
			tt.SetWindowHidden(true)
			check(false)
			if m.connList != nil || m.connPage.snapSig.Peek().Connections != nil {
				t.Fatal("retained hidden window snapshot")
			}
			tt.SetWindowHidden(false)
		}
		check(true)
		m.connPage.paused.Set(true)
		m.connPage.snap.Connections = []coreapi.Connection{{ID: "user-paused"}}
		tt.SetWindowHidden(true)
		check(false)
		if len(m.connPage.snap.Connections) != 1 {
			t.Fatal("lost manually paused snapshot")
		}
		tt.SetWindowHidden(false)
		tt.Close()
		check(false)
	})
}

func TestSilentLogLevelDoesNotDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newDashTestApp(t)
		if _, _, err := a.settings.Update(func(s *config.Settings) { s.Clash.LogLevel = "silent" }); err != nil {
			t.Fatal(err)
		}
		// No manager: any attempted core access would panic.
		a.logs.follow(a)
		synctest.Wait()
		a.logs.hub.restart()
		synctest.Wait()
	})
}
