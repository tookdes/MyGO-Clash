package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/tools"
)

func TestCtyRegionLocaleFallback(t *testing.T) {
	for _, tc := range []struct{ cc, locale, want string }{
		{"JP", "", "JP"}, {"GB", "qaa", "GB"}, {"invalid", "en", "invalid"},
		{"JP", "en", "Japan"}, {"GB", "zh-Hans", "英国"},
	} {
		if got := localizedRegionName(tc.cc, tc.locale); got != tc.want {
			t.Errorf("region %q in %q: got %q, want %q", tc.cc, tc.locale, got, tc.want)
		}
	}
}

func TestCtySummaryTracksOnlyRequestedSites(t *testing.T) {
	m := &mainUI{}
	m.ctyInit()
	s := &m.cty
	s.beginSites(s.sites[:2])
	if len(m.derived().measured) != 2 {
		t.Fatal("unrequested sites appeared in the summary")
	}
	s.rounds[s.sites[0].ID] = []int{45}
	s.stopCheck(ctySites)
	d := m.derived()
	if len(d.measured) != 1 || d.measured[0].ID != s.sites[0].ID || d.done != 1 || d.ok != 1 {
		t.Fatal("stop should retain only completed samples")
	}
}

func TestCtySiteRequestBudget(t *testing.T) {
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Host != "selected.invalid" {
			t.Errorf("unexpected test: %s", r.URL)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()
	p := &probeSession{ctx: t.Context(), proxy: proxy.URL}
	s := (&connectivityPage{cat: tools.CategoryGeneral, favoriteOrder: []string{"a", "b", "c", "d"}}).ensure()
	for _, id := range s.favoriteOrder {
		s.sites = append(s.sites, tools.Site{ID: id, URL: "http://selected.invalid/" + id})
	}
	s.sites = append(s.sites, tools.Site{ID: "excluded", URL: "http://unwanted.invalid/"})
	selected := ui.Untrack(s.selectedSites)
	report := func(r siteRound) {
		if r.delay <= 0 || r.id == "excluded" {
			t.Errorf("unexpected round: %+v", r)
		}
	}
	runSiteRounds(p, nil, report)
	runSiteRounds(&probeSession{ctx: t.Context()}, selected, report)
	if requests.Load() != 0 {
		t.Fatal("empty selection or missing proxy generated traffic")
	}
	runSiteRounds(p, selected[:1], report)
	if n := requests.Swap(0); n != siteRounds {
		t.Fatalf("single-site request count: %d", n)
	}
	runSiteRounds(p, selected, report)
	if n := requests.Swap(0); n != 4*siteRounds {
		t.Fatalf("favorites request count: %d", n)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p.ctx = ctx
	runSiteRounds(p, selected[:1], func(siteRound) { cancel() })
	if n := requests.Load(); n != 1 {
		t.Fatalf("stop did not suppress remaining rounds: %d", n)
	}
}

func TestCtySiteRunIsScopedAndFrozen(t *testing.T) {
	m, _ := ctyBench(t, "web", "", false)
	s := &m.cty
	s.favoriteOrder = []string{"apple", "google"}
	fav := s.categorySites(tools.CategoryGeneral, "", false)
	if len(fav) != 2 || fav[0].ID != "apple" || fav[1].ID != "google" {
		t.Fatalf("wrong favorites: %v", fav)
	}
	region := s.categorySites(tools.CategoryRegion, "japan", true)
	if len(region) == 0 || slices.ContainsFunc(region, func(st tools.Site) bool { return tools.SiteRegion(st) != "japan" }) {
		t.Fatalf("wrong region: %v", region)
	}
	web := s.categorySites("web", "", false)
	if len(web) == 0 || slices.ContainsFunc(web, func(st tools.Site) bool { return tools.SiteCategory(st) != "web" }) {
		t.Fatal("non-web site in selection")
	}
	if s.beginSites(nil) || !s.beginSites(fav[:1]) || s.beginSites(web) {
		t.Fatal("empty or overlapping request accepted, or single-site request rejected")
	}
	s.catSig.Set(tools.CategoryRegion)
	s.regionOpenSig.Set(false)
	if len(ui.Untrack(s.selectedSites)) != 0 {
		t.Fatal("a closed region selector must not test every country")
	}
	s.regionSig.Set("japan")
	s.regionOpenSig.Set(true)
	if selected := ui.Untrack(s.selectedSites); !slices.Equal(selected, region) {
		t.Fatal("the card and detail actions must use the selected country only")
	}
	s.catSig.Set("ai")
	if len(s.siteTargets) != 1 || !s.siteTargets["apple"] || len(s.rounds["apple"]) != 0 || len(s.rounds["google"]) != siteRounds {
		t.Fatal("single-site retest changed another site's rounds or expanded its scope")
	}
	if d := m.derived(); d.favorite.pending != 1 || d.byCat["web"].pending != 1 || d.byCat["ai"].pending != 0 {
		t.Fatal("unselected sites shown as testing")
	}
}

func TestCtySpeedCancelAndLateCompletion(t *testing.T) {
	s := (&connectivityPage{}).ensure()
	previous := &speedResult{SpeedSample: tools.SpeedSample{Phase: "done", Download: 120e6}}
	s.speed = previous
	ctx, cancel := context.WithCancel(context.Background())
	first := s.beginSpeed(cancel)
	if !s.speedBusy || s.speed.Phase != "latency" || s.speed.Download != 0 {
		t.Fatal("new run still displays the old sample")
	}
	s.stopSpeed()
	if ctx.Err() == nil || s.speedBusy || s.speed != previous {
		t.Fatal("cancel did not stop and restore the previous result")
	}
	second := s.beginSpeed(func() {})
	sample := tools.SpeedSample{Phase: "done", Download: 123e6, Error: "HTTP 503"}
	if s.finishSpeed(first, sample, "old", nil) != nil || s.speedRun != second || !s.speedBusy {
		t.Fatal("late done sample replaced the new run")
	}
	if r := s.finishSpeed(second, sample, "new", nil); r == nil || r.Download != 123e6 || r.Error == "" || r.Via != "new" || s.speedBusy {
		t.Fatal("partial result was lost")
	}
	third := s.beginSpeed(func() {})
	if s.finishSpeed(third, sample, "new", context.DeadlineExceeded) != nil || s.speed.Error == "" || s.speedBusy {
		t.Fatal("deadline should show an error without persisting incomplete measurements")
	}
}

func TestCtyCacheRetainsConcurrentChecks(t *testing.T) {
	a := &App{}
	a.dirs.Data = t.TempDir()
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			a.saveUICache(func(c *uiCache) {
				if i == 0 {
					c.Speed = &speedResult{SpeedSample: tools.SpeedSample{Phase: "done", Download: 123e6}}
				} else {
					c.CoreStarts = append(c.CoreStarts, int64(i))
				}
			})
		})
	}
	wg.Wait()
	cache := a.loadUICache()
	if cache.Speed == nil || cache.Speed.Download != 123e6 || len(cache.CoreStarts) != 11 {
		t.Fatal("concurrent UI cache updates overwrote one another")
	}
}

func TestCtyStopOnlySelectedJob(t *testing.T) {
	m := &mainUI{}
	m.ctyInit()
	s := &m.cty
	parent := t.Context()
	var jobs [ctySpeed]probeSession
	for i := range jobs {
		jobs[i].ctx = parent
		s.startCheck(&jobs[i], i)
	}
	s.ips["global"] = &exitIP{loading: true}
	s.checking["demo"] = true
	s.beginSites(s.sites[:1])
	s.stopCheck(ctySites)
	if jobs[ctySites].ctx.Err() == nil || s.sitesBusy || len(s.siteTargets) > 0 || jobs[ctyExit].ctx.Err() != nil || jobs[ctyUnlock].ctx.Err() != nil || len(s.checking) != 1 {
		t.Fatal("stopping the site batch should not affect IP or service checks")
	}
	replacement := &probeSession{ctx: parent}
	s.startCheck(replacement, ctySites)
	if replacement.ctx.Err() != nil || jobs[ctySites].ctx.Err() == nil {
		t.Fatal("retry inherited the old run's lifetime")
	}
	m.detach()
	if parent.Err() != nil || replacement.ctx.Err() == nil || jobs[ctyExit].ctx.Err() == nil || jobs[ctyUnlock].ctx.Err() == nil || len(s.checking)+len(s.ips) != 0 {
		t.Fatal("detaching must release all UI checks and leave the core alone")
	}
}

func TestCtyTileActions(t *testing.T) {
	// The synthetic window has no probe or network transport. Each play
	// button must select its own detail, never the neighboring tile.
	m := &mainUI{}
	m.state.Core.Status, m.state.Ready = coremgr.StatusRunning, true
	m.st.ConnectivityFavorites = []string{"apple", "google", "github", "wikipedia"}
	tt := dialogTester(m, m.connectivityView)
	defer tt.Close()
	s := &m.cty
	if n := len(ui.Untrack(s.selectedSites)); n != 4 {
		t.Fatalf("expected four favorites, got %d", n)
	}
	for _, width := range []float32{1100, 780} {
		tt.Resize(width, 720)
		tt.Advance(time.Second)
		for i, label := range []string{
			locales.RulesTestRun() + " · " + locales.ConnectivityIp(),
			locales.RulesTestRun() + " · " + locales.ConnectivitySites() + " (4)",
			fmt.Sprintf("%s · %s (%d)", locales.RulesTestRun(), locales.ConnectivityUnlock(), len(s.unlocks)),
			locales.SpeedStart() + " · 100 MB+",
		} {
			r, ok := tt.Find(label)
			if !ok || r.X+r.W > width || r.Y > 320 || r.H < 22 {
				t.Fatalf("unreachable action at width %g: %q %v", width, label, r)
			}
			tt.ClickAt(r.Center())
			tt.Advance(time.Second)
			if s.viewSig.Peek() != i {
				t.Fatalf("%q selected tile %d", label, s.viewSig.Peek())
			}
		}
	}
	// A result in one card must not move the action under the pointer
	// in the second row: the adjacent speed test can spend real traffic.
	before, ok := tt.Find(locales.SpeedStart() + " · 100 MB+")
	s.beginSites(s.sites[:1])
	tt.Advance(time.Second)
	after, found := tt.Find(locales.SpeedStart() + " · 100 MB+")
	if !ok || !found || before.Y != after.Y {
		t.Fatalf("speed action jumped as checks started: %v -> %v", before, after)
	}
	s.stopCheck(ctySites)
	canceled := false
	s.beginSpeed(func() { canceled = true })
	m.ctySetView(ctySites)
	tt.Advance(time.Second)
	if err := tt.Click(locales.SpeedStop() + " · " + locales.SpeedTitle()); err != nil || !canceled || s.speedBusy {
		t.Fatalf("stop must work without opening speed details: %v", err)
	}
}

func TestCtyNavigationAndSpeedResult(t *testing.T) {
	// No App, core, settings store or real transport. Exercise actual tile clicks.
	m := &mainUI{}
	m.state.Core.Status, m.state.Ready = coremgr.StatusRunning, true
	mounted := ui.NewSignal(true)
	tt := ui.NewTester(func() {
		m.pal = mainPalette(false, false, "", "")
		m.ensure()
		m.palSig.Set(m.pal)
		ui.Current().SetTheme(m.pal.Theme)
		ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			ui.Show(mounted, m.connectivityView)
		})
	}, 1100, 760)
	defer tt.Close()
	settle := func() { tt.Frame(); tt.Advance(time.Second) }
	settle()
	s := &m.cty
	if s.catSig.Peek() == "" || len(s.categorySites(s.catSig.Peek(), "", false)) == 0 {
		t.Fatal("default view has no sites")
	}
	for _, label := range []string{locales.ConnectivityIp(), locales.ConnectivityUnlock(), locales.ConnectivitySites(), locales.SpeedTitle()} {
		if err := tt.Click(label); err != nil {
			t.Fatal(err)
		}
		settle()
	}
	mounted.Set(false)
	settle()
	m.selectionSig.Update(incInt)
	mounted.Set(true)
	settle()
	if !tt.HasText(locales.SpeedStart()) || s.speedBusy || s.speed != nil || s.sitesRun != 0 || len(s.ips)+len(s.checking) != 0 {
		t.Fatalf("unexpected work or wrong detail after remount: %v", tt.Texts())
	}
	run := s.beginSpeed(func() {})
	settle()
	if !tt.HasText(locales.SpeedStop()) {
		t.Fatal("missing stop action")
	}
	s.finishSpeed(run, tools.SpeedSample{Phase: "done", Download: 123e6, Error: "HTTP 503"}, "test", nil)
	settle()
	if !tt.HasText("HTTP 503") || !tt.HasText(locales.SpeedAgain()) || !tt.HasText("123") {
		t.Fatalf("missing speed feedback: %v", tt.Texts())
	}
	m.ctySetView(ctySites)
	settle()
	if !tt.HasText("123") {
		t.Fatal("a stream error hid valid throughput on the summary tile")
	}
}
