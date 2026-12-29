package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/tools"
)

// The connectivity page, after MyIP (github.com/jason5ng32/MyIP): the
// addresses that sites at home and abroad see, the reachability of popular
// sites over several rounds, which streaming and AI services work, and the
// speed through the proxy.

var exitViews = []string{"domestic", "global", "cloudflare"}

const siteRounds = 5

type exitIP struct {
	info    *tools.IPInfo
	err     string
	loading bool
}

// unlockResult is a check's last result, as the page keeps it: the proxy
// it went through is the result's own Via.
type unlockResult struct {
	tools.Unlock
}

type speedResult struct {
	tools.SpeedSample
	At  time.Time `json:"at"`
	Via string    `json:"via,omitempty"`
}

// connectivityPage keeps the results and the independently cancellable jobs.
type connectivityPage struct {
	ips    map[string]*exitIP
	cancel [ctySpeed]context.CancelFunc // speed owns a separate run with rollback

	sites      []tools.Site
	rounds     map[string][]int
	sitesBusy  bool
	sitesRun   uint64      // number of manually requested runs
	roundsVer  uint64      // how many times the rounds changed
	derived    *ctyDerived // what the page worked out of them (derived)
	derivedKey derivedKey
	// landed is when each round of each site landed, for the mosaic's
	// cells to pop in from.
	landed map[string]*[siteRounds]time.Time

	unlocks  []tools.Unlock
	results  map[string]unlockResult
	checking map[string]bool

	speed     *speedResult
	speedBusy bool
	speedRun  *speedRun

	exit   string
	exitAt homeKey

	view          int     // the tile whose details show
	viewDir       float32 // 1: the details came from a tile further along
	cat           string  // the category of sites shown
	region        string  // in the region category, the country group shown
	regionOrder   []string
	regionOpen    bool
	regionPress   string    // the country row pressed
	regionPressAt time.Time // when
	regionLift    bool      // it is dragged
	regionFrom    int       // its slot as it was pressed
	regionDragY   float32   // how far the pointer moved it
	favoriteOrder []string
	hidden        []string // the presets taken off the page
	siteTargets   map[string]bool
	favPress      string    // the favorite card pressed
	favPressAt    time.Time // when
	favLift       bool      // it is dragged
	favFrom       int       // its slot as it was pressed
	favDrag       ui.Point  // how far the pointer moved it
	lazyKey       any       // the large grid whose cards in view lazyLo..lazyHi are
	lazyLo        int
	lazyHi        int

	manage     bool
	tab        int
	hiddenOpen bool // the hidden presets show in the list
	unlockMgr  bool // the checks to run are being chosen
	// The settings the lists were last made from (ctyFollow).
	unlockSig, siteSig, favSig string
	custName                   string
	custURL                    string
	custGrp                    int
	custErr                    string

	ipsVer         *ui.Signal[uint64]
	qualityVer     *ui.Signal[uint64]
	sitesVer       *ui.Signal[uint64]
	roundsVerSig   *ui.Signal[uint64]
	unlocksVer     *ui.Signal[uint64]
	speedVer       *ui.Signal[uint64]
	exitVer        *ui.Signal[uint64]
	viewSig        *ui.Signal[int]
	catSig         *ui.Signal[string]
	regionSig      *ui.Signal[string]
	regionOpenSig  *ui.Signal[bool]
	regionVer      *ui.Signal[uint64]
	manageSig      *ui.Signal[bool]
	tabSig         *ui.Signal[int]
	hiddenOpenSig  *ui.Signal[bool]
	unlockMgrSig   *ui.Signal[bool]
	custNameSig    *ui.Signal[string]
	custURLSig     *ui.Signal[string]
	custGrpSig     *ui.Signal[int]
	custErrSig     *ui.Signal[string]
	regionPressSig *ui.Signal[string]
	regionFromSig  *ui.Signal[int]
	regionDragYSig *ui.Signal[float32]
	regionLiftSig  *ui.Signal[bool]
	regionHoldStop func()
	regionAnchorY  float32
	regionDragDone bool
	favPressSig    *ui.Signal[string]
	favFromSig     *ui.Signal[int]
	favDragSig     *ui.Signal[ui.Point]
	favLiftSig     *ui.Signal[bool]
	favHoldStop    func()
	favAnchorWin   ui.Point
}

func incU64(v uint64) uint64 { return v + 1 }

func (s *connectivityPage) ensure() *connectivityPage {
	if s.ipsVer == nil {
		s.ipsVer = ui.NewSignal[uint64](0)
		s.qualityVer = ui.NewSignal[uint64](0)
		s.sitesVer = ui.NewSignal[uint64](0)
		s.roundsVerSig = ui.NewSignal(s.roundsVer)
		s.unlocksVer = ui.NewSignal[uint64](0)
		s.speedVer = ui.NewSignal[uint64](0)
		s.exitVer = ui.NewSignal[uint64](0)
		v := s.view
		if s.ips == nil && v == 0 {
			v = ctySites
		}
		s.viewSig = ui.NewSignal(v)
		s.catSig = ui.NewSignal(s.cat)
		s.regionSig = ui.NewSignal(s.region)
		s.regionOpenSig = ui.NewSignal(s.regionOpen)
		s.regionVer = ui.NewSignal[uint64](0)
		s.manageSig = ui.NewSignal(s.manage)
		s.tabSig = ui.NewSignal(s.tab)
		s.hiddenOpenSig = ui.NewSignal(s.hiddenOpen)
		s.unlockMgrSig = ui.NewSignal(s.unlockMgr)
		s.custNameSig = ui.NewSignal(s.custName)
		s.custURLSig = ui.NewSignal(s.custURL)
		s.custGrpSig = ui.NewSignal(s.custGrp)
		s.custErrSig = ui.NewSignal(s.custErr)
		s.regionPressSig = ui.NewSignal(s.regionPress)
		s.regionFromSig = ui.NewSignal(s.regionFrom)
		s.regionDragYSig = ui.NewSignal(s.regionDragY)
		s.regionLiftSig = ui.NewSignal(s.regionLift)
		s.favPressSig = ui.NewSignal(s.favPress)
		s.favFromSig = ui.NewSignal(s.favFrom)
		s.favDragSig = ui.NewSignal(s.favDrag)
		s.favLiftSig = ui.NewSignal(s.favLift)
	}
	return s
}

func (s *connectivityPage) bumpIps() {
	if s.ipsVer != nil {
		s.ipsVer.Update(incU64)
	}
}
func (s *connectivityPage) bumpQuality() {
	if s.qualityVer != nil {
		s.qualityVer.Update(incU64)
	}
}
func (s *connectivityPage) bumpSites() {
	if s.sitesVer != nil {
		s.sitesVer.Update(incU64)
	}
}
func (s *connectivityPage) bumpRounds() {
	if s.roundsVerSig != nil {
		s.roundsVerSig.Set(s.roundsVer)
	}
}
func (s *connectivityPage) bumpUnlocks() {
	if s.unlocksVer != nil {
		s.unlocksVer.Update(incU64)
	}
}
func (s *connectivityPage) bumpSpeed() {
	if s.speedVer != nil {
		s.speedVer.Update(incU64)
	}
}
func (s *connectivityPage) bumpExit() {
	if s.exitVer != nil {
		s.exitVer.Update(incU64)
	}
}
func (s *connectivityPage) bumpRegion() {
	if s.regionVer != nil {
		s.regionVer.Update(incU64)
	}
}

func (m *mainUI) ctyIpsVer() uint64     { return m.cty.ensure().ipsVer.Get() }
func (m *mainUI) ctyQualityVer() uint64 { return m.cty.ensure().qualityVer.Get() }
func (m *mainUI) ctySitesVer() uint64   { return m.cty.ensure().sitesVer.Get() }
func (m *mainUI) ctyRoundsVer() uint64  { return m.cty.ensure().roundsVerSig.Get() }
func (m *mainUI) ctyUnlocksVer() uint64 { return m.cty.ensure().unlocksVer.Get() }
func (m *mainUI) ctySpeedVer() uint64   { return m.cty.ensure().speedVer.Get() }
func (m *mainUI) ctyExitVer() uint64    { return m.cty.ensure().exitVer.Get() }
func (m *mainUI) ctyRegionVer() uint64  { return m.cty.ensure().regionVer.Get() }

func (m *mainUI) ctySetView(v int) {
	s := m.cty.ensure()
	if s.view == v && s.viewSig.Peek() == v {
		return
	}
	s.viewDir = 1
	if v < s.view {
		s.viewDir = -1
	}
	s.view = v
	s.viewSig.Set(v)
}

func (m *mainUI) ctySettingsKey() string {
	st := m.settingsRead()
	var b strings.Builder
	b.WriteString(strings.Join(st.UnlockHidden, ","))
	b.WriteByte('|')
	b.WriteString(strings.Join(st.UnlockEnabled, ","))
	b.WriteByte('|')
	b.WriteString(strings.Join(st.ConnectivityHidden, ","))
	for _, c := range st.ConnectivityCustom {
		b.WriteByte('|')
		b.WriteString(c.ID)
		b.WriteByte(' ')
		b.WriteString(c.URL)
	}
	b.WriteByte('|')
	b.WriteString(strings.Join(st.ConnectivityFavorites, ","))
	b.WriteByte('|')
	b.WriteString(strings.Join(st.UI.ConnectivityRegionOrder, ","))
	return b.String()
}

// uiCache keeps what the pages remember across launches, as the web page
// kept it in its local storage: the last checks and speed test.
type uiCache struct {
	Unlock map[string]unlockResult `json:"unlock,omitempty"`
	Speed  *speedResult            `json:"speed,omitempty"`
	// What the home page's sheets show over days (ui_history.go).
	ProfileUse map[string][]useMark `json:"profileUse,omitempty"`
	Takeover   []onMark             `json:"takeover,omitempty"`
	CoreStarts []int64              `json:"coreStarts,omitempty"`
}

var uiCacheMu sync.Mutex

func (a *App) uiCachePath() string { return filepath.Join(a.dirs.Data, "ui-cache.json") }

func (a *App) loadUICache() uiCache {
	uiCacheMu.Lock()
	defer uiCacheMu.Unlock()
	return a.readUICacheLocked()
}

func (a *App) readUICacheLocked() uiCache {
	var c uiCache
	if data, err := os.ReadFile(a.uiCachePath()); err == nil {
		_ = json.Unmarshal(data, &c)
	}
	return c
}

func (a *App) saveUICache(fn func(*uiCache)) {
	// Concurrent unlock callbacks and history writes must not undo a speed result.
	uiCacheMu.Lock()
	defer uiCacheMu.Unlock()
	c := a.readUICacheLocked()
	fn(&c)
	if data, err := json.Marshal(c); err == nil {
		_ = secure.WriteFileAtomic(a.uiCachePath(), data, 0o600)
	}
}

// ipQualities keeps the quality of addresses for a while, so that a
// refresh or a second card asking about the same address does not ask the
// services again; a failure is kept too: the services are free, and
// hammering them helps nobody.
var ipQualities = struct {
	sync.Mutex
	m map[string]*ipQualityEntry
}{m: map[string]*ipQualityEntry{}}

type ipQualityEntry struct {
	at time.Time
	q  *tools.IPQuality
}

// ipQualityRows are the lines of a kv that say what kind of line an
// address is and how risky it looks. They appear after the lookup and
// stay away when it fails.
func (m *mainUI) ipQualityRows(ip string, masked any) {
	has := func() bool {
		_ = m.ctyQualityVer()
		q := m.ipQualityOf(ip)
		return q != nil && (q.Kind != "" || q.Risk >= 0 || q.VPN || q.Tor || q.Proxy)
	}
	ui.Show(has, func() {
		m.kvRow(locales.IpqQuality, func() { m.ipQualityBadges(ip, masked) })
	})
}

// Rendering an address must never initiate a lookup, even after the cache expires.
func (m *mainUI) ipQualityOf(ip string) *tools.IPQuality {
	ipQualities.Lock()
	defer ipQualities.Unlock()
	if e := ipQualities.m[ip]; e != nil {
		return e.q
	}
	return nil
}

// Count quality checks as part of the IP action. Keep the stop button
// available until the last request, not merely the last address, returns.
func (m *mainUI) requestIPQuality(p *probeSession, ip string, done func()) {
	if ip == "" || p.ctx.Err() != nil {
		done()
		return
	}
	ipQualities.Lock()
	for key, cached := range ipQualities.m {
		if time.Since(cached.at) > 10*time.Minute {
			delete(ipQualities.m, key)
		}
	}
	if ipQualities.m[ip] != nil {
		ipQualities.Unlock()
		done()
		return
	}
	e := &ipQualityEntry{at: time.Now()}
	ipQualities.m[ip] = e
	ipQualities.Unlock()
	win, a := m.window(), m.a
	go func() {
		q, err := (Tools{a}).IPQuality(p.ctx, ip)
		ipQualities.Lock()
		if p.ctx.Err() != nil {
			if ipQualities.m[ip] == e {
				delete(ipQualities.m, ip)
			}
			ipQualities.Unlock()
			return
		}
		if err == nil {
			e.q = &q
		}
		ipQualities.Unlock()
		if win != nil {
			win.Update(func() {
				if p.ctx.Err() == nil {
					m.cty.bumpQuality()
					done()
				}
			})
		}
	}()
}

// exitNode follows the selections from the main group down to a node:
// where checks go out now.
func exitNode(v ProxiesView, mode string) string {
	groups := map[string]*ProxyGroup{}
	for i := range v.Groups {
		groups[v.Groups[i].Name] = &v.Groups[i]
	}
	var g *ProxyGroup
	if mode == "global" && v.Global != nil {
		g = v.Global
		groups[g.Name] = g
	} else {
		for i := range v.Groups {
			x := &v.Groups[i]
			if !x.Hidden && (x.Type == "Selector" || x.Type == "URLTest" || x.Type == "Fallback") {
				g = x
				break
			}
		}
	}
	name := ""
	for i := 0; g != nil && i < 10; i++ {
		name = g.Now
		g = groups[name]
	}
	return name
}

// ctyInit readies the page's state, from the cache of the last checks.
func (m *mainUI) ctyInit() {
	s, a := &m.cty, m.a
	if s.ips != nil {
		s.ensure()
		return
	}
	s.ips, s.rounds, s.checking, s.results = map[string]*exitIP{}, map[string][]int{}, map[string]bool{}, map[string]unlockResult{}
	if a != nil {
		cache := a.loadUICache()
		for k, v := range cache.Unlock {
			if k == "disney" { // the check's name before it took its site's
				k, v.ID = "disneyplus", "disneyplus"
			}
			s.results[k] = v
		}
		s.speed = cache.Speed
		s.sites = (Tools{a}).ConnectivitySites()
		cfg := a.settings.Get()
		s.regionOrder = regionOrder(cfg.UI.ConnectivityRegionOrder, tools.SiteRegions(s.sites))
		s.favoriteOrder = favoriteOrder(cfg.ConnectivityFavorites, s.sites)
		s.hidden = slices.Clone(cfg.ConnectivityHidden)
		s.unlocks = (Tools{a}).UnlockList()
	} else {
		st := m.st
		if m.stSig != nil {
			st = m.stSig.Peek()
		}
		s.sites = tools.EffectiveSites(st.ConnectivityHidden, st.ConnectivityCustom)
		s.regionOrder = regionOrder(st.UI.ConnectivityRegionOrder, tools.SiteRegions(s.sites))
		s.favoriteOrder = favoriteOrder(st.ConnectivityFavorites, s.sites)
		s.hidden = slices.Clone(st.ConnectivityHidden)
		s.unlocks = tools.UnlockList(st.UnlockHidden, st.UnlockEnabled)
	}
	if len(s.regionOrder) > 0 && s.region == "" {
		s.region = s.regionOrder[0]
	}
	if s.cat == "" {
		s.cat = tools.CategoryGeneral
		if cats := tools.SiteCategories(s.sites); len(s.favoriteOrder) == 0 && len(cats) > 0 {
			s.cat = cats[0]
		}
		if s.catSig != nil {
			s.catSig.Set(s.cat)
		}
	}
	if s.view == 0 {
		s.view = ctySites
	}
	s.ensure()
}

// ctyFollow keeps the page's lists to the settings as they change, here or
// on another device through sync: the checks, the sites and 常用.
func (m *mainUI) ctyFollow() {
	s := m.cty.ensure()
	st := m.st
	if m.stSig != nil {
		st = m.stSig.Peek()
	}
	changedU, changedS, changedR := false, false, false
	if sig := strings.Join(st.UnlockHidden, ",") + "|" + strings.Join(st.UnlockEnabled, ","); sig != s.unlockSig {
		s.unlockSig, s.unlocks = sig, tools.UnlockList(st.UnlockHidden, st.UnlockEnabled)
		changedU = true
	}
	sig := strings.Join(st.ConnectivityHidden, ",")
	for _, c := range st.ConnectivityCustom {
		sig += "|" + c.ID + " " + c.URL
	}
	if sig != s.siteSig {
		s.siteSig = sig
		s.sites = tools.EffectiveSites(st.ConnectivityHidden, st.ConnectivityCustom)
		s.hidden = slices.Clone(st.ConnectivityHidden)
		s.regionOrder = regionOrder(st.UI.ConnectivityRegionOrder, tools.SiteRegions(s.sites))
		s.favSig = "" // the favorites of sites no longer there go
		changedS, changedR = true, true
	}
	if rsig := strings.Join(st.UI.ConnectivityRegionOrder, ","); rsig != "" {
		next := regionOrder(st.UI.ConnectivityRegionOrder, tools.SiteRegions(s.sites))
		if !slices.Equal(next, s.regionOrder) {
			s.regionOrder = next
			changedR = true
		}
	}
	if sig := strings.Join(st.ConnectivityFavorites, ","); sig != s.favSig {
		s.favSig, s.favoriteOrder = sig, favoriteOrder(st.ConnectivityFavorites, s.sites)
		changedS = true
	}
	if changedU {
		s.bumpUnlocks()
	}
	if changedS {
		s.bumpSites()
	}
	if changedR {
		s.bumpRegion()
	}
}

func regionOrder(saved, available []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(available))
	for _, id := range saved {
		if slices.Contains(available, id) && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range available {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func (m *mainUI) saveRegionOrder() {
	m.set("ui.connectivityRegionOrder", slices.Clone(m.cty.regionOrder))
}

// favoriteOrder is the favorites saved, of the sites the page has.
func favoriteOrder(saved []string, sites []tools.Site) []string {
	known := map[string]bool{}
	for _, st := range sites {
		known[st.ID] = true
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(saved))
	for _, id := range saved {
		if known[id] && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func favoriteSet(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out
}

func (m *mainUI) saveFavoriteOrder() {
	m.set("connectivityFavorites", slices.Clone(m.cty.favoriteOrder))
}

func (m *mainUI) toggleFavorite(id string) {
	s := m.cty.ensure()
	if s.favoriteOrder == nil {
		s.favoriteOrder = []string{}
	}
	order := s.favoriteOrder
	if i := slices.Index(order, id); i >= 0 {
		s.favoriteOrder = slices.Delete(order, i, i+1)
	} else {
		s.favoriteOrder = append(order, id)
	}
	m.saveFavoriteOrder()
	s.bumpSites()
}

// moveFavorite moves the favorite at from to to, as a drag drops it.
func (m *mainUI) moveFavorite(from, to int) {
	s := m.cty.ensure()
	order := s.favoriteOrder
	if from < 0 || from >= len(order) || to < 0 || to >= len(order) || from == to {
		return
	}
	id := order[from]
	order = slices.Insert(slices.Delete(order, from, from+1), to, id)
	s.favoriteOrder = order
	m.saveFavoriteOrder()
	s.bumpSites()
}

// siteOp changes the page's sites through op, a Tools method, and takes
// the list it answers with; the favorites and hidden presets follow the
// settings it left.
func (m *mainUI) siteOp(op func(Tools) ([]tools.Site, error)) {
	s, a, win := m.cty.ensure(), m.a, m.window()
	go func() {
		sites, err := op(Tools{a})
		cfg := a.settings.Get()
		win.Update(func() {
			if err != nil {
				m.notice(Notice{Level: "error", Message: locales.CommonFailed(), Detail: err.Error()})
				return
			}
			s.sites = sites
			s.hidden = slices.Clone(cfg.ConnectivityHidden)
			s.favoriteOrder = favoriteOrder(cfg.ConnectivityFavorites, sites)
			s.regionOrder = regionOrder(cfg.UI.ConnectivityRegionOrder, tools.SiteRegions(sites))
			s.bumpSites()
			s.bumpRegion()
		})
	}()
}

// Editing the list never starts a check.
func (m *mainUI) setUnlockChecks(id string, on bool) {
	s, cfg := m.cty.ensure(), m.a.settings.Get()
	hidden, enabled := slices.Clone(cfg.UnlockHidden), slices.Clone(cfg.UnlockEnabled)
	optional := slices.ContainsFunc(tools.UnlockCatalog(), func(u tools.Unlock) bool { return u.ID == id && u.Optional })
	drop := func(l []string) []string { return slices.DeleteFunc(l, func(v string) bool { return v == id }) }
	switch {
	case optional && on:
		enabled = append(drop(enabled), id)
	case optional:
		enabled = drop(enabled)
	case on:
		hidden = drop(hidden)
	default:
		hidden = append(drop(hidden), id)
	}
	m.patch(map[string]any{"unlockHidden": hidden, "unlockEnabled": enabled})
	s.unlocks = tools.UnlockList(hidden, enabled)
	s.bumpUnlocks()
}

func (m *mainUI) reorderRegion(from, to int) bool {
	s := m.cty.ensure()
	order := s.regionOrder
	if from < 0 || from >= len(order) || to < 0 || to >= len(order) || from == to {
		return false
	}
	id := order[from]
	order = slices.Delete(order, from, from+1)
	order = slices.Insert(order, to, id)
	s.regionOrder = order
	s.bumpRegion()
	return true
}

func (m *mainUI) moveRegion(from, to int) {
	if m.reorderRegion(from, to) {
		m.saveRegionOrder()
	}
}

// Old callbacks must not even clear the next instance's busy indicators.
// Release those indicators on the UI thread as the old session goes away.
func (m *mainUI) resetChecks() {
	h := &m.home
	h.sitesBusy = 0
	h.selectionEpoch++
	h.pending = ""
	if h.pendingSig != nil {
		h.pendingSig.Set("")
	}
	if h.testingNode != nil {
		h.testingNode.Set("")
	}
	h.viewLoading, h.testing, h.loaded = false, false, homeKey{}
	clear(h.results)
	clear(h.delays)
	if h.sitesBusySig != nil {
		h.sitesBusySig.Set(0)
		h.viewLoadingSig.Set(false)
		h.testingSig.Set(false)
		m.bumpMap(h.resultsVer)
		m.bumpMap(h.delaysVer)
	}
	m.dash.autoBusy = false
	if m.dash.autoBusySig != nil {
		m.dash.autoBusySig.Set(false)
	}
	p := &m.proxies
	clear(p.testing)
	clear(p.delays)
	p.loaded = homeKey{}
	if p.loadingSig != nil {
		p.loadingSig.Set(false)
	}
	m.bumpMap(p.testingVer)
	m.bumpMap(p.delaysVer)
	s := &m.cty
	s.stopChecks()
	s.sitesBusy, s.siteTargets = false, nil
	s.exit, s.exitAt = "", homeKey{}
	clear(s.checking)
	clear(s.ips)
	clear(s.rounds)
	clear(s.landed)
	s.roundsVer++
	s.bumpRounds()
	s.bumpIps()
	s.bumpUnlocks()
	s.bumpSpeed()
	s.bumpExit()
}

// Each probe() call returns a private session. Scope its work and queued
// callbacks to one click, without canceling the core or another card.
func (s *connectivityPage) startCheck(p *probeSession, view int) {
	if stop := s.cancel[view]; stop != nil {
		stop()
	}
	p.ctx, s.cancel[view] = context.WithCancel(p.ctx)
}

func (s *connectivityPage) stopCheck(view int) {
	if view == ctySpeed {
		s.stopSpeed()
		return
	}
	if stop := s.cancel[view]; stop != nil {
		stop()
		s.cancel[view] = nil
	}
	switch view {
	case ctyExit:
		for key, ip := range s.ips {
			if ip.loading && ip.info == nil {
				delete(s.ips, key)
			} else {
				ip.loading = false
			}
		}
		s.bumpIps()
	case ctySites:
		s.sitesBusy, s.siteTargets = false, nil
		s.roundsVer++
		s.bumpRounds()
	case ctyUnlock:
		clear(s.checking)
		s.bumpUnlocks()
	}
}

func (s *connectivityPage) stopChecks() {
	for i, cancel := range s.cancel {
		if cancel != nil {
			s.stopCheck(i)
		}
	}
	s.stopSpeed()
}

func (m *mainUI) loadExitIPs() {
	s, a := m.cty.ensure(), m.a
	win := m.window()
	p := a.probe()
	if p == nil || win == nil || ui.Untrack(m.exitLoading) {
		return
	}
	s.startCheck(p, ctyExit)
	remaining := len(exitViews)
	done := func() { // UI thread only
		remaining--
		if remaining == 0 && p.ctx.Err() == nil {
			s.stopCheck(ctyExit)
		}
	}
	for _, v := range exitViews {
		e := s.ips[v]
		if e == nil {
			e = &exitIP{}
			s.ips[v] = e
		}
		e.loading = true
		go func() {
			ctx, cancel := context.WithTimeout(p.ctx, 20*time.Second)
			defer cancel()
			info, err := (Tools{a}).ExitIP(ctx, v)
			win.Update(func() {
				if p.ctx.Err() != nil {
					return
				}
				e.loading = false
				if err != nil {
					e.err, e.info = err.Error(), nil
					done()
				} else {
					e.info, e.err = &info, ""
					m.requestIPQuality(p, info.IP, done)
				}
				s.bumpIps()
			})
		}()
	}
	s.bumpIps()
}

// The grid and its action share the same immutable snapshot, including favorite order.
func (s *connectivityPage) categorySites(cat, region string, byRegion bool) []tools.Site {
	var of []tools.Site
	if cat == tools.CategoryGeneral {
		byID := map[string]tools.Site{}
		for _, st := range s.sites {
			byID[st.ID] = st
		}
		for _, id := range s.favoriteOrder {
			if st, ok := byID[id]; ok {
				of = append(of, st)
			}
		}
		return of
	}
	for _, st := range s.sites {
		if tools.SiteCategory(st) == cat && (!byRegion || tools.SiteRegion(st) == region) {
			of = append(of, st)
		}
	}
	return of
}

// Never turn a collapsed country list into a request for every region.
func (s *connectivityPage) selectedSites() []tools.Site {
	_ = s.sitesVer.Get()
	cat := s.catSig.Get()
	if cat == tools.CategoryRegion && !s.regionOpenSig.Get() {
		return nil
	}
	return s.categorySites(cat, s.regionSig.Get(), cat == tools.CategoryRegion)
}

func (s *connectivityPage) beginSites(sites []tools.Site) bool {
	if s.sitesBusy || len(sites) == 0 {
		return false
	}
	s.siteTargets = make(map[string]bool, len(sites))
	if s.landed == nil {
		s.landed = map[string]*[siteRounds]time.Time{}
	}
	for _, st := range sites {
		s.siteTargets[st.ID] = true
		delete(s.rounds, st.ID)
		delete(s.landed, st.ID)
	}
	s.sitesBusy = true
	s.roundsVer++
	s.sitesRun++
	s.bumpRounds()
	return true
}

func (m *mainUI) testCtySites(sites []tools.Site) {
	s, a := m.cty.ensure(), m.a
	p, win := a.probe(), m.window()
	if p == nil || win == nil || !s.beginSites(sites) {
		return
	}
	s.startCheck(p, ctySites)
	// Freeze the clicked selection. Changing category never expands this run.
	sites = slices.Clone(sites)
	// A round lands in the page a few times a second, in batches, rather
	// than a frame each: with a few dozen sites in flight a round lands every
	// ten milliseconds or so, and each frame builds every card in view.
	batch := &roundBatch{}
	var flushMu sync.Mutex
	flush := func() {
		flushMu.Lock()
		defer flushMu.Unlock()
		if done := batch.take(); len(done) > 0 {
			at := time.Now()
			win.Update(func() {
				if p.ctx.Err() != nil {
					return
				}
				s.roundsVer++
				for _, r := range done {
					k := len(s.rounds[r.id])
					s.rounds[r.id] = append(s.rounds[r.id], r.delay)
					if k < siteRounds {
						l := s.landed[r.id]
						if l == nil {
							l = new([siteRounds]time.Time)
							s.landed[r.id] = l
						}
						l[k] = at
					}
				}
				s.bumpRounds()
			})
		}
	}
	go func() {
		runSiteRounds(p, sites, func(r siteRound) { batch.add(r, flush) })
		flush()
		win.Update(func() {
			if p.ctx.Err() == nil {
				s.stopCheck(ctySites)
			}
		})
	}()
}

// Unlike the home-page default list, an empty selection means no work.
func runSiteRounds(p *probeSession, sites []tools.Site, emit func(siteRound)) {
	if p == nil || p.proxy == "" || len(sites) == 0 {
		return
	}
	jobs := make(chan tools.Site, len(sites))
	for _, st := range sites {
		jobs <- st
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(siteTestSlots, len(sites)) {
		wg.Go(func() {
			for st := range jobs {
				for range siteRounds {
					if p.ctx.Err() != nil {
						return
					}
					r := tools.TestSite(p.ctx, p.proxy, st)
					if p.ctx.Err() == nil {
						emit(siteRound{st.ID, r.DelayMs})
					}
				}
			}
		})
	}
	wg.Wait()
}

// siteFlush is how often the rounds that landed are handed to the page.
const siteFlush = 100 * time.Millisecond

type siteRound struct {
	id    string
	delay int
}

// roundBatch gathers the rounds that landed since the page last had any.
type roundBatch struct {
	mu      sync.Mutex
	pending []siteRound
	armed   bool
}

// add keeps a round, and has flush called once siteFlush has passed if it
// is not already due.
func (b *roundBatch) add(r siteRound, flush func()) {
	b.mu.Lock()
	b.pending = append(b.pending, r)
	arm := !b.armed
	b.armed = true
	b.mu.Unlock()
	if arm {
		time.AfterFunc(siteFlush, flush)
	}
}

// take hands over the rounds kept, and disarms.
func (b *roundBatch) take() []siteRound {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.pending
	b.pending, b.armed = nil, false
	return out
}

func bestRound(r []int) int {
	b := 0
	for _, d := range r {
		if d > 0 && (b == 0 || d < b) {
			b = d
		}
	}
	if len(r) == 0 {
		return -1
	}
	return b
}

func (m *mainUI) checkUnlock(ids []string) {
	s, a := m.cty.ensure(), m.a
	p := a.probe()
	if p == nil || m.window() == nil || len(s.checking) > 0 {
		return
	}
	if ids == nil {
		for _, u := range s.unlocks {
			ids = append(ids, u.ID)
		}
	}
	// tools.CheckUnlock treats an empty slice as all default checks.
	if len(ids) == 0 {
		return
	}
	for _, id := range ids {
		s.checking[id] = true
	}
	s.bumpUnlocks()
	s.startCheck(p, ctyUnlock)
	exit, win := s.exit, m.window()
	go func() {
		tools.CheckUnlock(p.ctx, p.proxy, ids, p.routeOf, func(u tools.Unlock) {
			if p.ctx.Err() != nil {
				return
			}
			// The core names the proxy each check went through; if it
			// could not, the page's exit is the best guess.
			u.Via = cmp.Or(u.Via, exit)
			r := unlockResult{u}
			a.saveUICache(func(c *uiCache) {
				if c.Unlock == nil {
					c.Unlock = map[string]unlockResult{}
				}
				c.Unlock[u.ID] = r
			})
			win.Update(func() {
				if p.ctx.Err() != nil {
					return
				}
				s.results[u.ID] = r
				delete(s.checking, u.ID)
				s.bumpUnlocks()
			})
		})
		win.Update(func() {
			if p.ctx.Err() == nil {
				s.stopCheck(ctyUnlock)
			}
		})
	}()
}

func mbps(bps float64) string {
	v := bps / 1e6
	switch {
	case v >= 100:
		return fmt.Sprintf("%.0f", v)
	case v >= 10:
		return fmt.Sprintf("%.1f", v)
	}
	return fmt.Sprintf("%.2f", v)
}

// sitesDialog manages the page's sites: one of the user's own added, and
// the whole list, each site once under its category, with its star (常用)
// and its ✕, which hides a preset (to be restored below) and deletes one of
// the user's own.
func (m *mainUI) sitesDialog() {
	s := m.cty.ensure()
	hostOf := func(u string) string {
		if v, err := url.Parse(u); err == nil && v.Host != "" {
			return strings.ToLower(v.Host)
		}
		return u
	}
	m.modal("sites", s.manageSig, func() {
		ui.Watch(s.manageSig.Get, func(open, _ bool) { s.manage = open })
		ui.Column().Style(style.Width(620), style.MaxHeight(600), style.Gap(12)).Children(func() {
			ui.Row().Style(style.Gap(8), style.Align(style.Center)).Children(func() {
				ui.Icon(icCirclePlus).Style(style.FontSize(16), style.TextColor(style.Palette.TextMuted))
				ui.Text(locales.ConnectivityManage).Style(style.FontSize(15), style.FontWeight(650))
			})
			m.segmentedFill("tab", s.tabSig, func(i int) {
				s.tab = i
				s.tabSig.Set(i)
			}, locales.ConnectivityTabCustom, locales.ConnectivityTabList)
			ui.Show(func() bool { return s.tabSig.Get() == 0 }, func() {
				// The fields share a row: a field grows along its parent, which
				// in this column would squeeze it to nothing.
				ui.Row().Key("fields").Style(style.Gap(12), style.Align(style.Start), style.NoShrink(true)).Children(func() {
					ui.Row().Style(style.Width(180), style.NoShrink(true)).Children(func() {
						m.rowField(locales.ConnectivityCustomName, "", "", func() {
							ui.TextInput(s.custNameSig).Placeholder(locales.ConnectivityCustomNamePh).MaxLength(20).Key("name")
						})
					})
					m.rowField(locales.ConnectivityCustomUrl, "", s.custErrSig, func() {
						ui.TextInput(s.custURLSig).Placeholder(locales.ConnectivityCustomUrlPh).Key("url")
					})
				})
				ui.Text(locales.ConnectivityCustomHint).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
				ui.Row().Style(style.Gap(8), style.Align(style.Center)).Children(func() {
					m.segmented("grp", s.custGrpSig, func(i int) {
						s.custGrp = i
						s.custGrpSig.Set(i)
					}, locales.ConnectivityGroupGlobal, locales.ConnectivityGroupDomestic)
					ui.Spacer()
					m.button("add", locales.CommonAdd, nil, "primary").Disabled(func() bool {
						return strings.TrimSpace(s.custNameSig.Get()) == "" || strings.TrimSpace(s.custURLSig.Get()) == ""
					}).OnClick(func() {
						hosts := map[string]bool{}
						for _, st := range s.sites {
							hosts[hostOf(st.URL)] = true
						}
						rawURL := strings.TrimSpace(s.custURLSig.Peek())
						rawName := strings.TrimSpace(s.custNameSig.Peek())
						u, err := url.Parse(rawURL)
						switch {
						case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "":
							s.custErr = locales.ConnectivityCustomBadUrl()
							s.custErrSig.Set(s.custErr)
						case hosts[strings.ToLower(u.Host)]:
							s.custErr = locales.ConnectivityCustomKnown()
							s.custErrSig.Set(s.custErr)
						default:
							host := strings.ToLower(u.Host)
							grp := s.custGrpSig.Peek()
							site := tools.Site{ID: host, Name: cmp.Or(rawName, host), URL: rawURL, Group: []string{"global", "domestic"}[grp]}
							m.siteOp(func(t Tools) ([]tools.Site, error) { return t.AddSite(context.Background(), site) })
							s.custName, s.custURL, s.custErr = "", "", ""
							s.custNameSig.Set("")
							s.custURLSig.Set("")
							s.custErrSig.Set("")
						}
					})
				})
			}, func() {
				gutter(ui.ScrollView().Style(style.Grow(1), style.Gap(10)), 14).Children(func() {
					ui.DynamicOn(s.sitesVer.Get, func(_ uint64) {
						for _, g := range tools.SiteCategories(s.sites) {
							var of []tools.Site
							for _, st := range s.sites {
								if tools.SiteCategory(st) == g {
									of = append(of, st)
								}
							}
							ui.Text(m.catLabel(g)).Key("g-"+g).Style(style.FontSize(11.5), style.TextColor(m.cFaint))
							m.rows("list-"+g, func() {
								for _, st := range of {
									ui.Row().Key(st.ID).Style(style.Padding(6, 10), style.Gap(8), style.Align(style.Center), listRow).Children(func() {
										m.logo(st.ID, st.Name, 20)
										ui.Text(st.Name).Style(style.SingleLine(true), style.Grow(1), style.Basis(0))
										ui.Text(hostOf(st.URL)).Style(style.FontSize(12), style.TextColor(m.cFaint), style.SingleLine(true))
										m.starButton(st.ID)
										id, tip := st.ID, locales.CommonDelete()
										if tools.IsKnownSite(id) {
											tip = locales.ConnectivityHide()
										}
										m.iconButton("del", icX, tip).OnClick(func() {
											m.siteOp(func(t Tools) ([]tools.Site, error) { return t.RemoveSite(context.Background(), id) })
										})
									})
								}
							})
						}
						// The presets taken off, folded away, each to be restored.
						if len(s.hidden) > 0 {
							fold := ui.ButtonBase().Key("hidden-head").Style(style.Direction(style.Horizontal), style.Gap(6), style.Padding(4, 0, 4, 0), style.Align(style.Center), style.Justify(style.Start))
							fold.Children(func() {
								ui.Icon(func() *ui.SVG {
									if s.hiddenOpenSig.Get() {
										return icChevronDown
									}
									return icChevronRight
								}).Style(style.FontSize(12), style.TextColor(m.cFaint))
								ui.Text(locales.ConnectivityHidden(fmt.Sprint(len(s.hidden)))).Style(style.FontSize(11.5), style.TextColor(m.cFaint)).ContentTransition(numRoll)
							})
							fold.OnClick(func() {
								next := !s.hiddenOpenSig.Peek()
								s.hiddenOpen = next
								s.hiddenOpenSig.Set(next)
							})
							ui.Show(s.hiddenOpenSig, func() {
								byID := map[string]tools.Site{}
								for _, st := range tools.ConnectivitySites {
									byID[st.ID] = st
								}
								ui.Column().Key("hidden").Style(
									style.Enter(style.Opacity(0), style.Collapse(true)),
									style.Exit(style.Opacity(0), style.Collapse(true)),
									ui.Animate(&ui.Transition{Position: true, Size: true, Colors: true, Shadow: true, Opacity: true, Animation: ui.Animation{Duration: 240 * time.Millisecond, Ease: easeOut}}),
								).Children(func() {
									m.rows("hidden-rows", func() {
										for _, id := range s.hidden {
											st, ok := byID[id]
											if !ok {
												continue
											}
											ui.Row().Key(id).Style(style.Padding(6, 10), style.Gap(8), style.Align(style.Center), listRow).Children(func() {
												ui.Box().Style(style.Opacity(0.5)).Children(func() { m.logo(st.ID, st.Name, 20) })
												ui.Text(st.Name).Style(style.TextColor(style.Palette.TextMuted), style.SingleLine(true), style.Grow(1), style.Basis(0))
												ui.Text(m.catLabel(tools.SiteCategory(st))).Style(style.FontSize(12), style.TextColor(m.cFaint), style.SingleLine(true))
												m.button("restore", locales.ConnectivityRestore, icRotateCcw, "ghost").OnClick(func() {
													m.siteOp(func(t Tools) ([]tools.Site, error) { return t.RestoreSites(context.Background(), []string{id}) })
												})
											})
										}
									})
								})
							})
						}
					})
					ui.Row().Style(style.Justify(style.End)).Children(func() {
						m.button("reset", locales.ConnectivityListReset, nil, "ghost").OnClick(func() {
							m.confirm(locales.ConnectivityListReset(), locales.ConnectivityListResetMsg(), locales.ConnectivityListReset(), func() {
								m.siteOp(func(t Tools) ([]tools.Site, error) { return t.ResetSites(context.Background()) })
							})
						})
					})
				})
			})
		})
	})
}

// starButton adds a site to 常用 and takes it out: an outline star, or a
// filled one, which pops as it turns.
func (m *mainUI) starButton(id string, sz ...float32) ui.Element {
	s := m.cty.ensure()
	size := float32(28)
	if len(sz) > 0 && sz[0] > 0 {
		size = sz[0]
	}
	onFn := func() bool {
		_ = s.sitesVer.Get()
		return slices.Contains(s.favoriteOrder, id)
	}
	tipFn := func() string {
		if onFn() {
			return locales.ConnectivityFavRemove()
		}
		return locales.ConnectivityFavAdd()
	}
	b := ui.ButtonBase().Key("star").Style(
		style.Width(size), style.Height(size), style.Radius(8), style.Align(style.Center), style.Justify(style.Center), style.NoShrink(true),
		style.Hover(style.Background(style.Palette.SurfaceHover)),
	).Label(tipFn).Tooltip(tipFn)
	pressable(b)
	b.Children(func() {
		ui.Box().Style(style.Width(15), style.Height(15)).Children(func() {
			ui.Show(onFn, func() {
				ui.Box().Key(true).Style(
					style.Position(style.Absolute), style.Left(0), style.Top(0), style.Right(0), style.Bottom(0),
					style.Align(style.Center), style.Justify(style.Center), starPop,
				).Children(func() {
					ui.Icon(icStarFill).Style(style.FontSize(15), style.TextColor(m.cAccent2))
				})
			}, func() {
				ui.Box().Key(false).Style(
					style.Position(style.Absolute), style.Left(0), style.Top(0), style.Right(0), style.Bottom(0),
					style.Align(style.Center), style.Justify(style.Center), starPop,
				).Children(func() {
					ui.Icon(icStar).Style(style.FontSize(15), style.TextColor(style.Palette.TextMuted))
				})
			})
		})
	})
	b.OnClick(func() {
		m.toggleFavorite(id)
	})
	return b
}

// starPop is how a star fills and empties: the filled one springs in.
var starPop = style.Of(
	style.Enter(style.Scale(0.4), style.Opacity(0)),
	style.Exit(style.Scale(0.7), style.Opacity(0)),
	ui.Animate(&ui.Transition{
		Colors: true, Pose: true, Opacity: true,
		Animation:    ui.Animation{Spring: ui.SpringOptions{Duration: 360 * time.Millisecond, Bounce: 0.45}},
		ExitDuration: 120 * time.Millisecond,
	}),
)

// unlockDialog chooses the checks that run: each default one may be turned
// off, and the optional ones (a few regions' services) on.
func (m *mainUI) unlockDialog() {
	s := m.cty.ensure()
	catalog := tools.UnlockCatalog()
	m.modal("unlock-checks", s.unlockMgrSig, func() {
		ui.Watch(s.unlockMgrSig.Get, func(open, _ bool) { s.unlockMgr = open })
		isOn := func(id string) bool {
			return slices.ContainsFunc(s.unlocks, func(u tools.Unlock) bool { return u.ID == id })
		}
		ui.Column().Style(style.Width(520), style.MaxHeight(600), style.Gap(12)).Children(func() {
			ui.Row().Style(style.Gap(8), style.Align(style.Center)).Children(func() {
				ui.Icon(icSlidersHorizontal).Style(style.FontSize(16), style.TextColor(style.Palette.TextMuted))
				ui.Text(locales.UnlockManage).Style(style.FontSize(15), style.FontWeight(650))
			})
			gutter(ui.ScrollView().Style(style.Grow(1), style.Gap(10)), 14).Children(func() {
				for _, g := range tools.UnlockGroups {
					var of []tools.Unlock
					for _, u := range catalog {
						if u.Group == g {
							of = append(of, u)
						}
					}
					if len(of) == 0 {
						continue
					}
					ui.Text(m.unlockGroupLabel(g)).Key("g-"+g).Style(style.FontSize(11.5), style.TextColor(m.cFaint))
					m.rows("checks-"+g, func() {
						for _, u := range of {
							u := u
							ui.Row().Key(u.ID).Style(style.Padding(6, 10), style.Gap(10), style.Align(style.Center)).Children(func() {
								m.logo(cmp.Or(u.Site, u.ID), u.Name, 20)
								ui.Text(m.unlockName(u)).Style(style.SingleLine(true), style.Grow(1), style.Basis(0))
								sw := ui.NewSignal(isOn(u.ID))
								ui.Watch(func() bool { _ = s.unlocksVer.Get(); return isOn(u.ID) }, func(v, _ bool) { sw.Set(v) })
								ui.Switch(sw, "").Key("sw").Label(m.unlockName(u)).OnChange(func() {
									m.setUnlockChecks(u.ID, sw.Peek())
								})
							})
						}
					})
				}
			})
		})
	})
}

// unlockName is a check's name as the page says it: the service's, or
// what is checked of it.
func (m *mainUI) unlockName(u tools.Unlock) string {
	switch u.ID {
	case "google-search":
		return locales.UnlockNameGoogleSearch()
	case "apple-region":
		return locales.UnlockNameAppleRegion()
	case "bing-region":
		return locales.UnlockNameBingRegion()
	case "steam":
		return locales.UnlockNameSteam()
	case "wikipedia-edit":
		return locales.UnlockNameWikipediaEdit()
	case "bilibili-hkmotw":
		return locales.UnlockNameBilibiliHkmotw()
	case "bilibili-tw":
		return locales.UnlockNameBilibiliTw()
	case "google-play":
		return locales.UnlockNameGooglePlay()
	case "youtube-cdn":
		return locales.UnlockNameYoutubeCdn()
	}
	return u.Name
}

// unlockDetailText says a result's detail in the page's language.
func unlockDetailText(d string) string {
	switch d {
	case "originals only":
		return locales.UnlockDetailOriginals()
	case "web only":
		return locales.UnlockDetailWebOnly()
	case "app only":
		return locales.UnlockDetailAppOnly()
	case "captcha":
		return locales.UnlockDetailCaptcha()
	case "blocked":
		return locales.UnlockDetailBlocked()
	case "challenge":
		return locales.UnlockDetailChallenge()
	case "overseas only":
		return locales.UnlockDetailOverseas()
	case "network error":
		return locales.UnlockDetailNetwork()
	case "unrecognized page":
		return locales.UnlockDetailUnrecognized()
	}
	return d
}

// unlockGroupLabel names a group of checks, by the site categories' words
// where there is one.
func (m *mainUI) unlockGroupLabel(g string) string {
	if g == "platform" {
		return locales.UnlockGroupPlatform()
	}
	return m.catLabel(g)
}

// ipQualityBadges says what kind of line an address is and how risky it
// looks, once the lookup is back.
func (m *mainUI) ipQualityBadges(ip string, masked any) {
	ui.DynamicOn(m.ctyQualityVer, func(_ uint64) {
		if q := m.ipQualityOf(ip); q != nil {
			m.ipQualityView(q, masked)
		} else {
			ui.Text("—").Style(style.FontSize(13), style.TextColor(m.cFaint))
		}
	})
}

// riskColor is the color of a risk score: green below a third, red from two
// thirds, amber between, the same wherever a risk shows.
func (m *mainUI) riskColor(risk int) style.Color {
	p := m.palette()
	switch {
	case risk >= 66:
		return p.Danger
	case risk >= 33:
		return p.Warning
	}
	return p.Success
}

func (m *mainUI) ipQualityView(q *tools.IPQuality, masked any) {
	kinds := map[string]string{"residential": "ipq.residential", "datacenter": "ipq.datacenter", "mobile": "ipq.mobile", "business": "ipq.business"}
	var flags []string
	if q.VPN {
		flags = append(flags, "VPN")
	}
	if q.Tor {
		flags = append(flags, "Tor")
	}
	if q.Proxy && !q.VPN && !q.Tor {
		flags = append(flags, locales.IpqProxy())
	}
	kind := kinds[q.Kind]
	// The badges and their mask take turns, each fading and growing in.
	turn := style.Of(
		style.Enter(style.Scale(0.85), style.Opacity(0)),
		ui.Animate(&ui.Transition{Position: true, Size: true, Colors: true, Shadow: true, Pose: true, Opacity: true, Animation: ui.Animation{Duration: 220 * time.Millisecond, Ease: easeOut}}),
	)
	maskedFn := func() bool { return readBool(masked) }
	ui.Show(maskedFn, func() {
		ui.Text("••••••").Key("ipq-masked").Style(style.FontSize(12.5), style.TextColor(m.cFaint), turn)
	}, func() {
		row := ui.Row().Key("ipq-shown").Style(style.Gap(4), style.Align(style.Center), turn).Tooltip(strings.Join(slices.DeleteFunc([]string{q.Org, q.Source}, func(s string) bool { return s == "" }), " · "))
		row.Children(func() {
			if kind != "" {
				m.badge(m.T(kind), "")
			}
			// The risk is the one badge that takes a color of its own, deeper
			// than the soft badges', for how risky the address is.
			if q.Risk >= 0 {
				colFn := func() style.Color { return m.riskColor(q.Risk) }
				bgFn := func() style.Color { return m.riskColor(q.Risk).Alpha(0.2) }
				ui.Row().Style(style.Height(20), style.Padding(0, 8), style.Radius(10), style.Background(bgFn), style.Align(style.Center), style.NoShrink(true)).Children(func() {
					ui.Text(locales.IpqRisk(fmt.Sprint(q.Risk))).Style(style.FontSize(11.5), style.FontWeight(650), style.TextColor(colFn), style.SingleLine(true))
				})
			}
			for _, f := range flags {
				m.badge(f, "warning")
			}
		})
	})
}
