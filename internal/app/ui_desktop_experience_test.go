package app

import (
	"fmt"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
)

func TestHomeGroupJump(t *testing.T) {
	m := &mainUI{a: newDashTestApp(t), page: "home", st: config.Defaults(), up: make([]int64, trafficLen), down: make([]int64, trafficLen)}
	m.st.UI.HomeCards = nil
	m.state.Core.Status = coremgr.StatusRunning
	m.state.Mode, m.state.Ready, m.state.SystemProxy = "rule", true, true
	m.home.loaded = homeKey{ready: true, mode: "rule"}
	m.dash.totalsAt = time.Now()
	m.home.view = ProxiesView{Groups: []ProxyGroup{
		{Name: "Hidden", Type: "Selector", Hidden: true},
		{Name: "Auto", Type: "URLTest", Now: "test-auto"},
		{Name: "Main", Type: "Selector", Now: "test-primary"},
		{Name: "Video", Type: "Selector", Now: "test-video"},
	}, Global: &ProxyGroup{Name: "GLOBAL", Type: "Selector", Now: "test-global"}}
	m.ensure()
	m.nav.sub["proxies"] = "sequences"
	tt := dialogTester(m, m.homeView)
	defer tt.Close()
	for _, w := range []float32{1100, 676, 420, 676} {
		tt.Resize(w, 800)
		tt.Advance(time.Second)
		if !tt.HasText("test-primary") || tt.HasText(locales.HomeAutoFastest()) || tt.HasText("test-auto") {
			t.Fatal(w, tt.Texts())
		}
		dial, ok := tt.Find(locales.HomeTakeover())
		if !ok || dial.W < 40 || dial.H < 40 {
			t.Fatalf("takeover switch not usable at %g: %v", w, dial)
		}
	}
	if err := tt.Click("Main"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(time.Second)
	if tt.HasText("Hidden") || tt.HasText("GLOBAL") {
		t.Fatal("hidden/global group exposed in rule mode")
	}
	if err := tt.Click("Video"); err != nil {
		t.Fatal(err, tt.Texts())
	}
	tt.Advance(time.Second)
	if !tt.HasText("test-video") || m.dash.sheet != "" || m.proxies.dial.Peek() != "Video" || m.home.pending != "" {
		t.Fatalf("picker didn't change preview only: %v, sheet=%s", tt.Texts(), m.dash.sheet)
	}
	if err := tt.Click(locales.HomeChangeNode()); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if m.page != "proxies" || m.nav.sub["proxies"] != "groups" || m.proxies.focus != "Video" || m.dash.sheet != "" {
		t.Fatalf("jump went to %s/%s %s sheet=%s", m.page, m.nav.sub["proxies"], m.proxies.focus, m.dash.sheet)
	}
	m.state.Mode = "global"
	m.home.loaded = homeKey{ready: true, mode: "global"}
	m.stateSig.Set(m.state)
	tt.Advance(time.Second)
	if !tt.HasText("test-global") {
		t.Fatal("global mode still shows rule group", tt.Texts())
	}
	m.state.Mode = "direct"
	m.home.loaded = homeKey{ready: true, mode: "direct"}
	m.stateSig.Set(m.state)
	tt.Advance(time.Second)
	if tt.HasText(locales.HomeChangeNode()) {
		t.Fatal("change-node button shown in direct mode")
	}
}

func TestHomeQuickSheetPutsNodesFirst(t *testing.T) {
	m := &mainUI{a: newDashTestApp(t), page: "home", st: config.Defaults()}
	m.state.Mode, m.state.Ready, m.state.Core.Status = "rule", true, coremgr.StatusRunning
	g := ProxyGroup{Name: "Main", Now: "node-00", Type: "Selector"}
	for i := range 18 {
		g.All = append(g.All, ProxyItem{Name: fmt.Sprintf("node-%02d", i), Delay: 10 + i, Type: "Vless"})
		m.home.view.Groups = append(m.home.view.Groups, ProxyGroup{Name: fmt.Sprintf("other-%d", i), Type: "URLTest", Now: "auto"})
	}
	m.home.view.Groups = append(m.home.view.Groups, g)
	tt := dialogTester(m, func() { m.groupSheet("exit", float32(586)) })
	defer tt.Close()
	tt.Resize(620, 530)
	tt.Advance(time.Second)
	if r, ok := tt.Find("node-01"); !ok || r.Y < 0 || r.Y+r.H > 530 {
		t.Fatalf("the list of other groups pushed the nodes off screen: %+v", r)
	}
	if err := tt.Click(locales.ProxiesSearch()); err != nil {
		t.Fatal(err)
	}
	tt.Type("NODE-17")
	tt.Advance(time.Second)
	if !tt.HasText("node-17") || tt.HasText("node-01") || m.home.pending != "" {
		t.Fatal("filter should only change visible candidates", tt.Texts())
	}
	tt.Type("-missing")
	tt.Advance(time.Second)
	if !tt.HasText(locales.ProxiesNoMatch()) || tt.HasText(locales.ConnEmpty()) {
		t.Fatal("wrong empty-state message", tt.Texts())
	}
}

func TestClosedHistoryLoadsOnlyWhenShown(t *testing.T) {
	m := &mainUI{a: newDashTestApp(t), page: "activity", st: config.Defaults()}
	m.state.Core.Status = coremgr.StatusRunning
	s := &m.connPage
	s.total = 3000
	tt := dialogTester(m, m.connectionsView)
	defer tt.Close()
	if tt.HasText(locales.ConnClosed()+" 3000") || !tt.HasText(fmt.Sprintf("%s 0", locales.ConnActive())) {
		t.Fatal(tt.Texts())
	}
	s.search.Set("test")
	tt.Frame()
	tt.Advance(20 * time.Second)
	if s.request != 0 {
		t.Fatalf("active tab requested history %d times", s.request)
	}
	if err := tt.Click(locales.ConnClosed()); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if s.request != 1 {
		t.Fatalf("want one immediate history load, got %d", s.request)
	}
	tt.SetWindowHidden(true)
	tt.Advance(10 * time.Second)
	if s.request != 1 {
		t.Fatal("polling while hidden")
	}
	tt.SetWindowHidden(false)
	tt.Frame()
	if s.request != 2 {
		t.Fatal("missing refresh on return", s.request)
	}
}

func TestTailscaleMachineMapIsPassive(t *testing.T) {
	m := &mainUI{a: newDashTestApp(t), st: config.Defaults()}
	m.st.Tailscale.Mode = "embedded"
	m.ts = coreapi.TailscaleStatus{Source: "embedded", BackendState: "Running", Peers: []coreapi.TailscalePeer{
		{ID: "online", DNSName: "office-lab.tail.ts.net", Online: true, TailscaleIPs: []string{"100.64.0.1"}},
		{ID: "offline", HostName: "offline", TailscaleIPs: []string{"100.64.0.2"}},
		{ID: "unaddressed", HostName: "no-ip", Online: true},
	}}
	tt := dialogTester(m, func() { m.tailnetSheet(float32(960)) })
	defer tt.Close()
	tt.Advance(2 * time.Minute)
	if !tt.HasText(locales.TsPing()+" · "+locales.TsOnline()+" (1)") || len(m.tsPage.pings)+len(m.tsPage.pinging) != 0 {
		t.Fatal("map must offer only eligible peers and wait for a click", tt.Texts())
	}
}

func TestTailscaleMachineRename(t *testing.T) {
	m := &mainUI{a: newDashTestApp(t), page: "tailscale", st: config.Defaults()}
	m.st.Tailscale.Mode = "embedded"
	peer := coreapi.TailscalePeer{ID: "id", HostName: "SERVER-123", DNSName: "office-lab.tail.ts.net.", TailscaleIPs: []string{"100.64.0.1"}, Online: true, ExitNodeOption: true}
	m.ts = coreapi.TailscaleStatus{Source: "embedded", BackendState: "Running", ExitNodeID: peer.ID, Peers: []coreapi.TailscalePeer{peer}}
	key := trayKey(m.ts)
	tt := dialogTester(m, func() { m.tsExitNode(); m.tsPeers() })
	defer tt.Close()
	m.tsPage.searchSig.Set("server-123")
	tt.Frame()
	count := func(name string) int {
		n := 0
		for _, s := range tt.Texts() {
			if s == name {
				n++
			}
		}
		return n
	}
	if count("office-lab") != 2 {
		t.Fatal("hostname search should show both renamed device and exit", tt.Texts())
	}
	peer.DNSName = "new-lab.tail.ts.net"
	m.ts.Peers = []coreapi.TailscalePeer{peer}
	m.tsSig.Set(m.ts)
	tt.Advance(time.Second)
	if count("new-lab") != 2 || key == trayKey(m.ts) {
		t.Fatal("rename didn't update all labels", tt.Texts())
	}
	peer.DNSName = ""
	if peer.DisplayName() != "SERVER-123" {
		t.Fatal("missing hostname fallback")
	}
	peer.HostName = ""
	if peer.DisplayName() != "100.64.0.1" {
		t.Fatal("missing address fallback")
	}
}
