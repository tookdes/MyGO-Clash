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

// A pending UI callback must not block the independent accounting stream.
// A remount consumes just the latest snapshot, not the hidden interval.
func TestHiddenWindowKeepsAccountingAndResumesAtLatest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		emitters := make(chan func(coreapi.Connections), 1)
		a := &App{ctx: t.Context(), conns: newHub(func(ctx context.Context, emit func(coreapi.Connections)) error {
			emitters <- emit
			<-ctx.Done()
			return ctx.Err()
		})}
		accounting, stop := a.conns.subscribeBackground()
		defer stop()
		emit := <-emitters
		m := newMainUI(a)
		m.connPage.started = true
		tt := ui.NewTester(func() { m.watchWindowStreams(ui.Current()) }, 320, 180)
		defer tt.Close()
		tt.Frame()
		synctest.Wait()
		send := func(id string) {
			t.Helper()
			emit(coreapi.Connections{Connections: []coreapi.Connection{{ID: id}}})
			synctest.Wait()
			select {
			case snapshot := <-accounting:
				if len(snapshot.Connections) != 1 || snapshot.Connections[0].ID != id {
					t.Fatal("wrong accounting frame", id)
				}
			default:
				t.Fatal("missing accounting frame", id)
			}
		}
		send("visible")
		tt.Frame()
		if len(m.connList) != 1 || m.connList[0].ID != "visible" {
			t.Fatal("missing initial frame")
		}
		send("queued") // deliberately do not run its UI callback here
		tt.SetWindowHidden(true)
		synctest.Wait()
		before := m.connsVer.Peek()
		send("hidden")
		send("latest")
		tt.Frame()
		if m.connList != nil || m.connsVer.Peek() != before || a.conns.hasForeground() {
			t.Fatal("hidden UI kept consuming connection snapshots")
		}
		tt.SetWindowHidden(false)
		synctest.Wait()
		tt.Frame()
		if len(m.connList) != 1 || m.connList[0].ID != "latest" || m.connsVer.Peek() != before+1 || len(emitters) != 0 {
			t.Fatal("did not resume from the existing stream's latest frame")
		}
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
