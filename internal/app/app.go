// Package app is MyGO-Clash itself: it ties the core, profiles, settings,
// the system proxy, Tailscale and sync together, and gives them to the
// interface (a web page that calls the services bound here) and to the
// tray, the global shortcuts and the native quick panel.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	// The Chinese MyGo itself speaks, for its own controls, menus and
	// dialogs: the app ships Chinese, so it carries the packages.
	_ "github.com/egoist/mygo/locales/zh-Hans"
	_ "github.com/egoist/mygo/locales/zh-Hant"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/corehost"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/diag"
	"github.com/mygo-clash/mygo-clash/internal/logx"
	"github.com/mygo-clash/mygo-clash/internal/paths"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/service"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
	"github.com/mygo-clash/mygo-clash/internal/usage"
	"github.com/mygo-clash/mygo-clash/internal/webrtc"
)

// Version is the app's version, set by main.
var Version = "dev"

// App is the running app.
type App struct {
	name  string
	slug  string
	dirs  paths.Dirs
	ready chan struct{}
	ctx   context.Context
	stop  context.CancelFunc

	sealer   *secure.Sealer
	secrets  *secure.Secrets
	settings *config.Store
	profiles *profiles.Manager
	core     *coremgr.Manager
	coreLog  *logx.RotatingFile

	// Offline lifecycle tests substitute both OS boundaries.
	probeService func(context.Context, string) (service.Status, error)
	newLauncher  func(string) coremgr.Launcher
	probeTun     func(*coreapi.TunState) (tunObservation, error)
	tunState     *coreapi.TunState // observed listener and owner, guarded by applyMu
	tunOwner     *coreapi.Client

	guard      sysproxy.Guard
	proxyLease *sysproxy.Lease
	pac        sysproxy.PACServer

	traffic     *hub[coreapi.Traffic]
	memory      *hub[coreapi.Memory]
	conns       *hub[coreapi.Connections]
	usage       *usage.Store
	usageOut    ownUsage
	usageRemote remoteUsageCache
	// alerts remembers the warnings given about subscriptions.
	alerts     *quotaAlerts
	alertsOnce sync.Once
	geo        *geoCache
	logs       *logRing
	timeline   diag.Timeline

	ts     *tailscaleManager
	et     *easyTierManager
	syncer *syncer
	nudge  *nudger
	tray   *trayUI
	panel  *quickPanel
	main   mainWindow
	// keepRunning ends what keeps App Nap off.
	keepRunning func()
	updates     *updateChecker

	outdatedTold  atomic.Bool  // the user heard that the service needs updating
	serviceUpdate atomic.Bool  // the service was updated quietly, or tried
	svcUpdating   atomic.Bool  // the service is being updated quietly now
	coreSeen      atomic.Int32 // the restarts of a crash the user has heard of

	backupMu      sync.Mutex         // serialize local backup naming and retention
	activateMu    sync.Mutex         // select, apply and possibly restore the previous profile
	takeoverMu    sync.Mutex         // serialize the dashboard's two-stage handoffs
	startMu       sync.Mutex         // includes launcher selection, fallback and deferred recovery
	stopCoreRetry context.CancelFunc // guarded by startMu
	tunEpoch      atomic.Uint64      // invalidate deferred restarts even on off/on cycles
	reconcile     runtimeReconciler
	reapply       struct {
		sync.Mutex
		timer    runtimeTimer
		profile  bool
		explicit bool // coalescing must not downgrade a local edit
	}
	lastRoutes   appliedRoutes   // guarded by applyMu
	lastVerified verifiedApply   // identity only; never authority without a fresh live receipt
	applyRetry   *applyRecovery  // guarded by applyMu
	applyPaused  *coreapi.Client // exhausted full-reload budget, guarded by applyMu
	pausedProbe  *applyRecovery  // read-only evidence check; never a fresh retry sequence
	mixedID      string          // last locally probed commit; guarded by applyMu
	mixedPort    int             // revision-bound repair target, never an advertised listener
	mixedRetry   *mixedOutage    // independent from profile retries; guarded by applyMu
	meshResumeAt time.Time       // rate limit reloads if mesh starts keep failing; guarded by applyMu
	applyMu      sync.Mutex      // one configuration at a time
	sysproxyMu   sync.Mutex      // one system proxy switch at a time
	sysApplying  atomic.Int32    // in-flight system proxy applies; tray keeps expected state until 0
	tunApplying  atomic.Int32    // in-flight TUN applies/restarts; tray keeps expected state until 0

	quitRestore    chan struct{} // macOS: cleanup joins the early restore
	quitDeadline   time.Time     // current macOS restore phase, guarded by mu
	lastSysApplied bool
	policyPending  bool         // retry a failed browser restore during cleanup
	proxyPending   bool         // a failed restore must be retried even after saving "off"
	proxyRetry     runtimeTimer // pending guard enable or restoration, under sysproxyMu
	proxyRetryWait time.Duration
	lastSysSpec    sysProxySpec
	writeWebRTC    func(webrtc.Handling, string) error // simulated policy store in lifecycle tests
	setSysProxy    func(sysproxy.Proxy) error          // test seam for sysproxy.Set; nil uses sysproxy.Set

	mu         sync.Mutex
	state      AppState
	runtime    *profiles.Runtime
	win        *mygo.Window
	lightTimer *time.Timer
	lightID    uint64
	wakeTimer  runtimeTimer
	wakeID     uint64
	quitting   bool
	cleaned    bool
	released   bool // the system proxy is off for good
	pendingURL *url.URL
	linksReady bool
	hotkeys    []string // UI thread only
}

// Main runs the app. It returns when the app quits.
func Main() {
	corehost.AppVersion = Version
	a := &App{ready: make(chan struct{})}
	a.ctx, a.stop = context.WithCancel(context.Background())
	if !mygo.App.RequestSingleInstanceLock() {
		return // the running instance takes over
	}
	if slices.Contains(os.Args[1:], quitArg) {
		return // asked to quit an app that is not running
	}
	mygo.App.OnSecondInstance(func(args []string, _ string) {
		if slices.Contains(args, "restore-network") {
			return // recovery refuses to run alongside a live app
		}
		for _, arg := range args {
			if arg == quitArg {
				// The Windows installer and uninstaller ask the running app
				// to quit this way, so that it puts the system proxy back
				// instead of being killed.
				a.quit()
				return
			}
		}
		for _, arg := range args {
			if isDeepLink(arg) {
				a.handleURL(arg)
				return
			}
		}
		a.showMain()
	})
	mygo.App.OnOpenURL(a.handleURL)
	mygo.App.OnWindowAllClosed(func() {}) // live on in the tray
	mygo.App.OnActivate(func(visible bool) {
		if !visible {
			a.showMain()
		}
	})
	mygo.App.OnBeforeQuit(a.beforeQuit)
	mygo.App.OnQuit(a.cleanup)
	useUpdater()
	// On macOS the app starts out of the Dock, and showMain brings its
	// icon in with the window: LSUIElement in mygo.json keeps macOS from
	// showing the icon as it launches the app, before any code runs, and
	// the policy given before Run keeps MyGo from making the app a regular
	// one as it starts, which would bounce the icon in for a silent start.
	if runtime.GOOS == "darwin" {
		mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)
	}
	mygo.App.WhenReady(a.start)
	useAppMenu()
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}

// quitArg, as the only argument of a second start, makes the running app
// quit: `MyGO-Clash.exe --quit`.
const quitArg = "--quit"

func isDeepLink(s string) bool {
	return strings.HasPrefix(s, "clash://") || strings.HasPrefix(s, "mygo-clash://")
}

// waitReady waits until the app started, for bound methods called early.
func (a *App) waitReady(ctx context.Context) error {
	select {
	case <-a.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *App) start() {
	if err := a.init(); err != nil {
		// A corrupt settings/profile file must not strand the previous
		// session's proxy when startup never reaches the ready callback.
		if a.proxyLease != nil {
			if restoreErr := a.proxyLease.Set(sysproxy.Proxy{}); restoreErr != nil {
				err = errors.Join(err, restoreErr)
			}
		}
		if a.dirs.Data != "" {
			err = errors.Join(err, webrtc.Apply(webrtc.Unset, filepath.Join(a.dirs.Data, "webrtc-policy.json")))
		}
		log.Printf("start: %v", err)
		mygo.Dialog.Error("MyGO-Clash cannot start", err.Error())
		mygo.App.Exit(1)
		return
	}
	// Never carry default-interface UDP permission from a previous TUN
	// across startup. The first confirmed route can relax it again.
	a.applyWebRTC(a.settings.Get())
	close(a.ready)
	// The proxy serves the whole system from the tray: macOS's App Nap
	// would slow it as soon as no window shows.
	a.keepRunning = mygo.Power.KeepRunning("Serving the proxy")
	st := a.settings.Get()
	a.applyTheme(st)
	a.applyLocale(st)
	profiles.HomeCountry = homeCountry(mygo.App.Region().Locale)
	log.Printf("switch: at start, system proxy %s, guard %s (%ds), TUN %s, mode %s", onOff(st.SystemProxy.Enabled), onOff(st.SystemProxy.Guard), st.SystemProxy.GuardInterval, onOff(st.Tun.Enabled), st.Clash.Mode)
	a.tray = newTrayUI(a)
	a.panel = newQuickPanel(a)
	if st.TrayClick == "panel" {
		// Once the app has settled, so as not to slow its start.
		time.AfterFunc(2*time.Second, func() { mygo.RunOnMain(a.panel.prepare) })
	}
	a.updates = newUpdateChecker(a)
	if !st.SilentStart && !mygo.App.WasOpenedAtLogin() {
		a.showMain()
	} else if runtime.GOOS == "darwin" {
		mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)
	}
	a.registerHotkeys()
	a.watchWake()
	if a.proxyLease != nil || !st.SystemProxy.Enabled {
		go a.clearStaleProxy(st)
	}
	go func() {
		a.startCore(context.Background())
		go a.watchServiceAvailability()
		// A native WLAN snapshot can arrive immediately. Don't let a
		// matching TUN rule run before the first service check completes.
		a.watchWiFi()
	}()
	initialSync := a.syncer.start()
	go func() {
		if waitForInitialSync(a.ctx, initialSync) {
			a.profiles.RunScheduler(a.ctx, a.onProfileUpdated)
		}
	}()
	go a.background()
	a.startDebug()
	a.applyControl(st)
	a.mu.Lock()
	a.linksReady = true
	pending := a.pendingURL
	a.mu.Unlock()
	if pending != nil {
		a.reviewSubscription(pending)
	}
}

func (a *App) init() error {
	a.name = mygo.App.Name()
	if a.name == "" {
		a.name = "MyGO-Clash"
	}
	a.slug = paths.Slug(a.name)
	data, err := mygo.App.Path(mygo.PathUserData)
	if err != nil {
		return err
	}
	logs, err := mygo.App.Path(mygo.PathLogs)
	if err != nil {
		logs = filepath.Join(data, "logs")
	}
	cache, err := mygo.App.Path(mygo.PathCache)
	if err != nil {
		cache = filepath.Join(data, "cache")
	}
	if a.dirs, err = paths.New(data, logs, cache); err != nil {
		return err
	}
	paths.CleanRuns(data, a.name)
	// mygo's updater asks GitHub with the default client.
	http.DefaultClient.Transport = newGitHubTransport(a)
	appLog := &logx.RotatingFile{Path: filepath.Join(logs, "app.log"), MaxSize: 4 << 20, MaxFiles: 3}
	log.SetOutput(io.MultiWriter(os.Stderr, appLog))
	log.Printf("MyGO-Clash %s (mihomo %s) on %s/%s", Version, corehost.MihomoVersion(), runtime.GOOS, runtime.GOARCH)

	if a.sealer, err = secure.Open(a.name, data); err != nil {
		return fmt.Errorf("open the key store: %w", err)
	}
	a.proxyLease = sysproxy.NewLease(data, a.sealer)
	log.Printf("secrets are kept in %s", a.sealer.Keyring().Name())
	if a.secrets, err = secure.OpenSecrets(filepath.Join(data, "secrets.bin"), a.sealer); err != nil {
		return err
	}
	if a.settings, err = config.LoadWithSealer(filepath.Join(data, "settings.json"), a.sealer); err != nil {
		return err
	}
	st := a.settings.Get()
	a.coreLog = &logx.RotatingFile{Path: filepath.Join(logs, "core.log"), MaxSize: int64(st.Logs.MaxSizeMB) << 20, MaxFiles: st.Logs.MaxFiles}
	if a.profiles, err = profiles.Open(a.dirs.Profiles, a.sealer); err != nil {
		return err
	}
	a.profiles.ProxyAddr = a.mixedAddr
	a.profiles.CandidateInputs = func(uid string) profiles.Inputs {
		return a.inputsFor(a.settings.Get(), uid)
	}
	a.profiles.OnChange = a.onProfilesChanged
	a.profiles.OnEdit = func(uid string) { a.profileChange(uid, true, true) }

	a.core = &coremgr.Manager{
		Bootstrap: a.bootstrap,
		OnState:   a.onCoreState,
		OnReady:   a.onCoreReady,
	}
	a.traffic = newHub(func(ctx context.Context, emit func(coreapi.Traffic)) error {
		c, err := a.core.Must()
		if err != nil {
			return err
		}
		return c.StreamTraffic(ctx, emit)
	})
	a.memory = newHub(func(ctx context.Context, emit func(coreapi.Memory)) error {
		c, err := a.core.Must()
		if err != nil {
			return err
		}
		return c.StreamMemory(ctx, emit)
	})
	a.conns = newHub(a.pollConnections)
	a.usage = usage.Open(filepath.Join(a.dirs.Data, "usage.json"))
	a.geo = newGeoCache(a)
	a.applyStatsOptions(st)
	a.logs = newLogRing(2000)
	a.logs.follow(a) // publish the log hub before the UI or control API can read it
	a.ts = newTailscaleManager(a)
	a.et = &easyTierManager{a: a}
	a.syncer = newSyncer(a)
	a.profiles.OnSyncChange = func() { a.syncer.categoryChanged("profiles") }
	a.nudge = newNudger(a)
	a.nudge.start()
	a.state = AppState{Mode: st.Clash.Mode, MixedPort: st.Clash.MixedPort, Service: ServiceState{Supported: serviceSupported()}}
	logx.CleanOld(logs, st.Logs.AutoCleanDays)
	return nil
}

// mixedAddr returns the address of the core's mixed proxy, "" when the
// core is not running.
func (a *App) mixedAddr() string {
	if a.core == nil || a.core.Client() == nil {
		return ""
	}
	st := a.snapshot()
	if !st.Ready || st.MixedPort <= 0 {
		return ""
	}
	return fmt.Sprintf("127.0.0.1:%d", st.MixedPort)
}

// proxyURL is the proxy for requests that go through the core.
func (a *App) proxyURL() string {
	if addr := a.mixedAddr(); addr != "" {
		return "http://" + addr
	}
	return ""
}

// ---- State ----

func (a *App) updateState(fn func(*AppState)) {
	a.mu.Lock()
	fn(&a.state)
	s := a.state
	a.mu.Unlock()
	_ = StateEvent.Broadcast(s)
	if a.tray != nil {
		a.tray.refresh()
	}
	if a.panel != nil {
		a.panel.invalidate()
	}
	a.main.refresh()
}

func (a *App) snapshot() AppState {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state
}

// notify shows a toast while the main window is in front, and otherwise
// errors and warnings as system notifications whose click opens n.Page.
func (a *App) notify(n Notice) {
	if n.Level == "" {
		n.Level = "info"
	}
	if !a.inFront() && (n.Level == "error" || n.Level == "warning" || n.Important) && a.settings != nil && a.settings.Get().Notifications && mygo.NotificationsSupported() {
		title, body := n.Message, n.Detail
		if body == "" {
			title, body = a.name, n.Message
		}
		nt := mygo.NewNotification(mygo.NotificationOptions{Title: title, Body: body})
		page := n.Page
		nt.OnClick(func() { a.navigate(page) })
		// Show waits for the system, and on macOS for the user to allow
		// notifications the first time; a toast stands in when they're not.
		go func() {
			if err := nt.Show(); err != nil {
				log.Printf("notification: %v", err)
				_ = NoticeEvent.Broadcast(n)
				a.main.notice(n)
			}
		}()
		return
	}
	_ = NoticeEvent.Broadcast(n)
	a.main.notice(n)
}

// inFront reports whether the main window is visible and focused.
func (a *App) inFront() bool {
	a.mu.Lock()
	win := a.win
	a.mu.Unlock()
	return win != nil && !win.IsDestroyed() && win.IsVisible() && win.IsFocused()
}

// notifyErr reports err, if any; a click on its notification opens page.
func (a *App) notifyErr(page, msg string, err error) {
	if err == nil {
		return
	}
	log.Printf("%s: %v", msg, err)
	a.notify(Notice{Level: "error", Message: msg, Detail: err.Error(), Page: page})
}

// ---- Windows ----

// showMain shows the main window, creating it when it does not exist (in
// lightweight mode, or the first time).
func (a *App) showMain() {
	mygo.RunOnMain(func() { a.openMain("") })
}

// Creation, navigation and destruction are serialized on the UI thread.
func (a *App) openMain(page string) {
	a.mu.Lock()
	win := a.win
	if a.lightTimer != nil {
		a.lightTimer.Stop()
		a.lightTimer = nil
	}
	wasLight := a.state.Lightweight
	a.mu.Unlock()
	if wasLight {
		a.updateState(func(s *AppState) { s.Lightweight = false })
	}
	if runtime.GOOS == "darwin" {
		mygo.App.SetActivationPolicy(mygo.ActivationPolicyRegular)
	}
	if win != nil && !win.IsDestroyed() {
		if page != "" {
			a.main.Load().navigate(page)
		}
		if win.IsMinimized() {
			win.Restore()
		}
		win.Show()
		win.Focus()
		mygo.App.Focus()
		return
	}
	opts := mygo.WindowOptions{
		Title:           a.name,
		Width:           1120,
		Height:          740,
		MinWidth:        880,
		MinHeight:       580,
		StateKey:        "main",
		Hidden:          true,
		TitleBarStyle:   mygo.TitleBarHidden,
		TitleBarHeight:  44,
		BackgroundColor: windowBackground(a.settings.Get()),
	}
	m := newMainUI(a)
	if page != "" {
		m.navigate(page)
	}
	opts.Content = ui.View(m.view)
	// A swipe between pages goes back, as a mouse's back button does.
	opts.Page.SwipeNavigation = true
	win = mygo.NewWindow(opts)
	win.OnReadyToShow(func() {
		win.Show()
		win.Focus()
	})
	win.OnClose(func(e *mygo.CloseEvent) {
		a.mu.Lock()
		quitting := a.quitting
		a.mu.Unlock()
		if quitting {
			return
		}
		// Closing the window keeps the app in the tray.
		e.PreventDefault()
		win.Hide()
		a.afterHide()
	})
	win.OnClosed(func() { a.detachMain(win, m) })
	a.main.Store(m)
	m.attach(win)
	a.mu.Lock()
	a.win = win
	a.mu.Unlock()
}

// afterHide hides the Dock icon on macOS and starts the timer of
// lightweight mode.
func (a *App) afterHide() {
	if runtime.GOOS == "darwin" {
		mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)
	}
	st := a.settings.Get()
	if !st.Lightweight.AutoEnter {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lightTimer != nil {
		a.lightTimer.Stop()
	}
	a.lightID++
	id := a.lightID
	a.lightTimer = time.AfterFunc(time.Duration(st.Lightweight.DelayMinutes)*time.Minute, func() {
		mygo.RunOnMain(func() { a.enterLightweightOnMain(id) })
	})
}

// enterLightweight closes the main window, which frees its memory; the core, the tray and the quick panel stay.
func (a *App) enterLightweight() {
	mygo.RunOnMain(func() { a.enterLightweightOnMain(0) })
}

func (a *App) detachMain(win *mygo.Window, m *mainUI) {
	if m == nil || !a.main.CompareAndSwap(m, nil) {
		return
	}
	a.mu.Lock()
	if a.win == win {
		a.win = nil
	}
	a.mu.Unlock()
	m.detach()
}

func (a *App) enterLightweightOnMain(timerID uint64) {
	a.mu.Lock()
	if timerID != 0 && (a.lightTimer == nil || timerID != a.lightID) {
		a.mu.Unlock()
		return // shown again since the timer fired
	}
	if a.lightTimer != nil {
		a.lightTimer.Stop()
		a.lightTimer = nil
	}
	win := a.win
	a.mu.Unlock()
	a.detachMain(win, a.main.Load())
	if win != nil && !win.IsDestroyed() {
		win.Destroy()
	}
	if runtime.GOOS == "darwin" {
		mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)
	}
	a.updateState(func(s *AppState) { s.Lightweight = true })
}

func (a *App) toggleMain() {
	a.mu.Lock()
	win := a.win
	a.mu.Unlock()
	if win != nil && !win.IsDestroyed() && win.IsVisible() && win.IsFocused() {
		win.Hide()
		a.afterHide()
		return
	}
	a.showMain()
}

// navigate shows the main window on a page: "proxies", "settings/sync" (a
// tab of the settings), or home when page is empty.
func (a *App) navigate(page string) {
	if page == "" {
		page = "home"
	}
	mygo.RunOnMain(func() { a.openMain(page) })
}

// ---- Deep links ----

// Keep at most one request, including while the UI dispatch is pending.
func (a *App) handleURL(raw string) {
	sub := deepLinkSubscription(raw)
	if sub == nil {
		return
	}
	a.mu.Lock()
	if a.pendingURL != nil || a.quitting {
		a.mu.Unlock()
		return
	}
	a.pendingURL = sub
	ready := a.linksReady
	a.mu.Unlock()
	if ready {
		a.reviewSubscription(sub)
	}
}

// ---- Quitting ----

const (
	quitRestoreBudget  = 8 * time.Second
	quitRestoreReserve = 2 * time.Second
)

// MyGo calls this for an OS logout too. Restore before destroying windows;
// never veto shutdown. Cleanup retries anything still pending on OnQuit.
func (a *App) beforeQuit(event *mygo.QuitEvent) {
	if event != nil && event.SessionEnding && a.setSysProxy == nil {
		sysproxy.SessionEnding()
	}
	a.mu.Lock()
	a.quitting = true
	if runtime.GOOS == "darwin" {
		if a.quitRestore != nil || a.cleaned {
			a.mu.Unlock()
			return
		}
		// Begin immediately, not inside applicationShouldTerminate's main-
		// thread callback. OnQuit joins before the PAC or core is closed.
		done := make(chan struct{})
		a.quitRestore = done
		a.quitDeadline = time.Now().Add(quitRestoreBudget - quitRestoreReserve)
		a.mu.Unlock()
		go func() {
			defer close(done)
			a.releaseSystem()
		}()
		return
	}
	a.mu.Unlock()
	a.releaseSystem()
}

// releaseSystem puts the system's settings back: the system proxy off and
// the browsers' WebRTC policy unset. Left behind, the proxy would point
// every app at a port nothing listens on after a restart.
func (a *App) releaseSystem() {
	select {
	case <-a.ready:
	default:
		return
	}
	a.mu.Lock()
	done := a.released
	a.released = true
	a.mu.Unlock()
	a.sysproxyMu.Lock()
	defer a.sysproxyMu.Unlock()
	if done && !a.proxyPending && !a.policyPending {
		return
	}
	a.stopProxyRetry()
	a.guard.Stop()
	if a.proxyLease != nil || a.snapshot().SystemProxy || a.proxyPending {
		err := a.restoreProxyOnExit()
		a.proxyPending = err != nil
		if err != nil {
			log.Printf("restore the system proxy: %v", err)
		}
	}
	// cleanup retries a failed beforeQuit restore before closing the PAC.
	if !a.proxyPending {
		a.pac.Close()
	}
	// Retry a failed policy cleanup on quit. Simulations never touch it.
	if (done && !a.policyPending) || a.setSysProxy != nil || a.dirs.Data == "" {
		return
	}
	err := webrtc.Apply(webrtc.Unset, filepath.Join(a.dirs.Data, "webrtc-policy.json"))
	a.policyPending = err != nil
	if err != nil {
		log.Printf("webrtc policy: %v", err)
	}
}

// clearStaleProxy turns off a system proxy the app left pointing at itself
// when it could not quit properly (killed, or the power cut): with the
// app's proxy off, nothing would listen there.
func (a *App) clearStaleProxy(st config.Settings) {
	a.sysproxyMu.Lock()
	defer a.sysproxyMu.Unlock()
	if a.isReleased() || a.snapshot().SystemProxy {
		return
	}
	if a.proxyLease != nil {
		if a.snapshot().Ready && a.settings.Get().SystemProxy.Enabled {
			return
		}
		// Only a sealed record proves ownership, never a matching port or
		// a PAC path that might belong to a different client.
		if err := a.sysproxySet(sysproxy.Proxy{}); err != nil {
			a.proxyPending = true
			a.scheduleProxyRetry(false)
			a.updateState(func(s *AppState) { s.SystemProxyError = err.Error() })
			log.Printf("restore the system proxy: %v", err)
		} else if a.proxyPending {
			a.stopProxyRetry()
			a.proxyPending = false
			a.updateState(func(s *AppState) { s.SystemProxyError = "" })
		}
		return
	}
	if a.setSysProxy != nil || a.settings.Get().SystemProxy.Enabled {
		return
	}
	sys, err := sysproxy.Get()
	if err != nil || !sys.Enabled || !ours(sys, st) {
		return
	}
	log.Printf("switch: system proxy off (left on by the last run)")
	if err := sysproxy.Set(sysproxy.Proxy{Enabled: false}); err != nil {
		log.Printf("turn the system proxy off: %v", err)
	}
}

// ours reports whether the system's proxy is one the app sets: its own
// address, or its PAC server.
func ours(sys sysproxy.Proxy, st config.Settings) bool {
	if sys.PAC != "" {
		u, err := url.Parse(sys.PAC)
		return err == nil && isLoopback(u.Hostname()) && u.Path == "/commands/pac"
	}
	return sys.Port == st.Clash.MixedPort && (strings.EqualFold(sys.Host, st.SystemProxy.Host) || isLoopback(sys.Host))
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Join the early writer before giving the final ownership check its own
// bounded reserve. Window teardown can outlast even the early deadline.
func (a *App) finishSystemRestore(restore <-chan struct{}) {
	if restore != nil {
		<-restore
		a.mu.Lock()
		remaining := max(time.Until(a.quitDeadline), 0)
		a.quitDeadline = time.Now().Add(remaining + quitRestoreReserve)
		a.mu.Unlock()
	} else if runtime.GOOS == "darwin" {
		a.mu.Lock()
		a.quitDeadline = time.Now().Add(quitRestoreBudget)
		a.mu.Unlock()
	}
	a.releaseSystem()
}

// cleanup puts the system back as it was: the system proxy off and the
// core stopped (which removes its routes).
func (a *App) cleanup() {
	select {
	case <-a.ready:
	default:
		return
	}
	if a.keepRunning != nil {
		a.keepRunning()
	}
	a.mu.Lock()
	done, restore := a.cleaned, a.quitRestore
	a.cleaned, a.quitting = true, true
	if a.wakeTimer != nil {
		a.wakeTimer.Stop()
		a.wakeTimer = nil
	}
	a.mu.Unlock()
	if done {
		return
	}
	control.stop()
	a.finishSystemRestore(restore)
	// The embedded node may have changed since its last periodic poll.
	// Read before canceling the watch and keep the full stop budget below.
	if a.ts != nil {
		flush, finish := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		a.ts.flushState(flush)
		finish()
	}
	a.stop()
	if err := a.usage.Flush(); err != nil {
		log.Printf("save the traffic statistics: %v", err)
	}
	a.pac.Close()
	a.syncer.stop()
	a.nudge.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a.core.Stop(ctx)
	mygo.GlobalShortcut.UnregisterAll()
	log.Printf("bye")
}

// quit quits the app.
func (a *App) quit() { mygo.App.Quit() }

var errNotReady = errors.New("the app is starting")

// Recheck an existing tunnel on resume. A healthy listener is left intact.
// Coalesce bursts (such as Windows Modern Standby).
func (a *App) watchWake() {
	mygo.Power.OnResume(a.scheduleWake)
}

func (a *App) scheduleWake() {
	fence := a.tunFence()
	proxyRev := a.routeRevisions().Proxy
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.quitting || a.ctx.Err() != nil {
		return
	}
	if a.wakeTimer != nil {
		a.wakeTimer.Stop()
	}
	a.wakeID++
	id := a.wakeID
	// A manual restart, supervisor recovery or older deferred wake may
	// already rebuild the device while this callback is waiting.
	before, epoch := fence.client, fence.epoch
	a.wakeTimer = a.afterRuntime(workWake, 3*time.Second, func(job *runtimeJob) {
		// Proxy-only users may have missed OS notifications during sleep.
		// Wake the existing guard without waiting for a TUN or a service.
		if !fence.runtimeFence.current(a) {
			a.claimWake(id)
			return
		}
		if proxyRev == a.routeRevisions().Proxy && !a.nudgeWakeGuard(id) {
			return
		}
		a.note(diag.Wake, nil, 0, 0)
		if !fence.current(a) {
			a.claimWake(id)
			return
		}
		// Do not tear down a functioning TUN while the physical interface
		// is still associating or acquiring its first address.
		if before != nil && a.settings.Get().Tun.Enabled && !a.awaitWakeLink(id, epoch, uplinkReady) {
			a.claimWake(id)
			return
		}
		// Unlike a repeated manual click, a wake is not interchangeable with
		// the active operation. Serialize first, then recheck the event/intent.
		a.startMu.Lock()
		defer a.startMu.Unlock()
		if !a.claimWake(id) || before == nil || !job.current() {
			return
		}
		if err := a.recoverTunFor(fence, true); err == nil && a.core.Client() != before && a.core.State().Status == coremgr.StatusRunning && a.snapshot().Tun {
			a.notify(Notice{Level: "info", Message: tr(a, "tunWake")})
		}
	})
}

// Nudge only the live timer. Keep it pending for the separate, serialized
// TUN check, which may still need to await a physical link.
func (a *App) nudgeWakeGuard(id uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.quitting || a.ctx.Err() != nil || a.wakeTimer == nil || id != a.wakeID {
		return false
	}
	a.guard.CheckOnWake()
	return true
}

// Stop cannot recall a timer callback already waiting on mu.
func (a *App) claimWake(id uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wakeTimer == nil || id != a.wakeID {
		return false
	}
	a.wakeTimer = nil
	return !a.quitting && a.ctx.Err() == nil
}
