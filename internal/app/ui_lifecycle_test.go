package app

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestSnapshotMailboxAndRetiredUpstream(t *testing.T) {
	emitters := make(chan func(int), 2)
	h := newHub(func(ctx context.Context, emit func(int)) error {
		emitters <- emit
		<-ctx.Done()
		return ctx.Err()
	})
	snap, stop := h.subscribe(1)
	defer stop()
	events, unsubscribe := h.Subscribe()
	defer unsubscribe()
	old := <-emitters
	old(1)
	old(2)
	if len(snap) != 1 || <-snap != 2 || len(events) != 2 || <-events != 1 || <-events != 2 {
		t.Fatal("snapshot coalescing changed event delivery")
	}
	h.restart()
	current := <-emitters
	current(3)
	old(4)
	if v, ok := h.Last(); !ok || v != 3 || len(snap) != 1 || <-snap != 3 {
		t.Fatal("retired upstream delivered a value")
	}
	stop()
	unsubscribe()
	current(5)
	if _, ok := h.Last(); ok {
		t.Fatal("last unsubscribe retained a snapshot")
	}
}

func TestMainDetachAndRemount(t *testing.T) {
	a := &App{}
	m := &mainUI{a: a}
	a.main.Store(m)
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	logs, cancelLogs := context.WithCancel(context.Background())
	m.logs.users, m.logs.stop = 1, cancelLogs
	m.logs.appendEvents(coreapi.LogEvent{Payload: "old"})
	s := &m.connPage
	s.ensure()
	s.started = true
	mount := s.mount
	v := coreapi.Connections{Connections: []coreapi.Connection{{ID: "old"}}}
	s.accept(v)
	s.ends["old"] = time.Now()
	m.connList = v.Connections
	m.syncPg.mounted = true
	m.syncPg.devices = []DeviceInfo{{}}
	a.detachMain(nil, m)
	if ctx.Err() == nil || logs.Err() == nil || a.main.Load() != nil || m.connList != nil || m.syncPg.devices != nil {
		t.Fatal("detach retained a window resource")
	}
	s.accept(v)
	if s.mount == mount || s.started || s.ends != nil || s.snapSig.Peek().Connections != nil || m.logs.logsSig.Peek() != nil {
		t.Fatal("retired page retained data or accepted a late snapshot")
	}
	s.ensure()
	s.started = true
	s.accept(v)
	if len(s.snapSig.Peek().Connections) != 1 {
		t.Fatal("remounted page did not accept a snapshot")
	}
	next := &mainUI{a: a}
	a.main.Store(next)
	a.detachMain(nil, m)
	if a.main.Load() != next {
		t.Fatal("late close detached the replacement window")
	}
}

func TestUICacheBounds(t *testing.T) {
	m := &mainUI{}
	routes := make([]coreapi.Connection, maxRouteHist+1)
	for i := range routes {
		routes[i] = coreapi.Connection{Chains: []string{strconv.Itoa(i)}, DownloadSpeed: 1}
	}
	m.noteRoutes(routes)
	if len(m.routeHist) != maxRouteHist {
		t.Fatal("route history overflow")
	}
	for range routeLen {
		m.noteRoutes(nil)
	}
	if len(m.routeHist) != 0 {
		t.Fatal("idle routes retained")
	}
	v := vizState{acc: map[string]float32{"old": 1, "live": 2}, sumOut: map[string]float32{"old": 1}}
	v.prune(flowData{srcs: []flowNode{{name: "live"}}})
	if len(v.acc) != 1 || v.acc["live"] != 2 || len(v.sumOut) != 0 {
		t.Fatal("stale visualization cache")
	}
	s := &m.proxies
	s.delays = map[string]map[string]int{"old": {"a": 1}, "g": {"old": 1}}
	g := ProxyGroup{Name: "g"}
	for i := range maxCachedDelays + 1 {
		name := strconv.Itoa(i)
		g.All = append(g.All, ProxyItem{Name: name})
		s.delays["g"][name] = i
	}
	s.view.Groups = []ProxyGroup{g}
	s.pruneDelays()
	if len(s.delays) != 1 || len(s.delays["g"]) != maxCachedDelays || s.delays["g"]["old"] != 0 {
		t.Fatal("delay cache not bounded by live inventory")
	}
	m.logs.appendEvents(make([]coreapi.LogEvent, logsMax+1)...)
	m.logs.appendEvents(coreapi.LogEvent{Payload: "last"})
	if len(m.logs.logs) != logsMax || m.logs.logs[logsMax-1].ev.Payload != "last" {
		t.Fatal("log cap or ordering")
	}
}
