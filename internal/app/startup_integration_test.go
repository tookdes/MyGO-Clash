package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
)

// Only a private test socket. No application, proxy, system service or TUN.
type startupLauncher struct {
	starts atomic.Int32
	active atomic.Pointer[startupProc]
}
type startupProc struct {
	done chan struct{}
	once sync.Once
}

func (*startupLauncher) Mode() string { return "service" }
func (l *startupLauncher) Start(context.Context, coreapi.Bootstrap) (coremgr.Process, error) {
	l.starts.Add(1)
	p := &startupProc{done: make(chan struct{})}
	l.active.Store(p)
	return p, nil
}
func (p *startupProc) Done() <-chan struct{}      { return p.done }
func (*startupProc) PID() int                     { return 42 }
func (*startupProc) Err() error                   { return nil }
func (p *startupProc) Stop(context.Context) error { p.once.Do(func() { close(p.done) }); return nil }

func startupApp(t *testing.T, handler http.Handler) (*App, *startupLauncher) {
	t.Helper()
	sock, ln := startupSocket(t)
	srv := &http.Server{Handler: handler}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	a := isolatedStartupApp(t, sock, "proxies: []\nproxy-groups: []\nrules: [MATCH]\n")
	a.profiles.RecordSelection("G", "B")
	return a, &startupLauncher{}
}

// Share the headless application, not the simulated core or its responses.
func isolatedStartupApp(t *testing.T, sock, content string) *App {
	t.Helper()
	a := newDashTestApp(t)
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Notifications = false }); err != nil {
		t.Fatal(err)
	}
	a.setSysProxy = func(sysproxy.Proxy) error { t.Error("unexpected system proxy change"); return nil }
	var err error
	a.sealer, err = secure.NewSealer(secure.RandomBytes(32), nil)
	if err != nil {
		t.Fatal(err)
	}
	a.profiles, err = profiles.Open(t.TempDir(), a.sealer)
	if err != nil {
		t.Fatal(err)
	}
	item, err := a.profiles.Create(a.ctx, profiles.NewProfile{Type: profiles.TypeLocal, Name: "offline", Content: content})
	if err != nil {
		t.Fatal(err)
	}
	if err = a.profiles.SetCurrent(item.UID); err != nil {
		t.Fatal(err)
	}
	a.ts = newTailscaleManager(a)
	a.et = &easyTierManager{a: a}
	a.core = &coremgr.Manager{Bootstrap: func(string) coreapi.Bootstrap { return coreapi.Bootstrap{Socket: sock} }, OnState: a.onCoreState, OnReady: a.onCoreReady}
	t.Cleanup(func() { a.core.Stop(context.Background()) })
	return a
}

func TestStartupBarrierAndRestart(t *testing.T) {
	var applies, restored atomic.Int32
	var a *App
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"pid":42,"features":1,"privileged":true}`)
	})
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		applies.Add(1)
		if a.snapshot().Ready || a.core.Client() != nil || a.probe() != nil || a.mixedAddr() != "" || a.core.State().Status != coremgr.StatusStarting {
			t.Error("health alone exposed a ready core")
		}
		// The first response emulates an existing revision 6 service.
		if applies.Load() == 1 {
			fmt.Fprint(w, `{"mixedPort":7897}`)
		} else {
			fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
		}
	})
	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"mixed-port":7897,"tun":{"enable":false}}`)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"proxies":{"G":{"type":"Selector","now":"A","all":["A","B"]}}}`)
	})
	mux.HandleFunc("PUT /proxies/G", func(w http.ResponseWriter, r *http.Request) {
		if a.snapshot().Ready || a.probe() != nil {
			t.Error("checks started before restoring selections")
		}
		restored.Add(1)
		w.WriteHeader(204)
	})
	var l *startupLauncher
	a, l = startupApp(t, mux)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := a.core.Start(ctx, l); err != nil {
		t.Fatal(err)
	}
	p := a.probe()
	if p == nil || p.proxy != "http://127.0.0.1:7897" || !a.snapshot().Ready || restored.Load() != 1 {
		t.Fatalf("not ready after restore: %+v", a.snapshot())
	}
	if err := a.applyTo(ctx, nil, true); err != nil {
		t.Fatal(err)
	}
	a.reapply.Lock()
	queued := a.reapply.timer != nil
	a.reapply.Unlock()
	if applies.Load() != 1 || queued {
		t.Fatal("unchanged mesh caused an extra apply")
	}
	if err := a.core.Start(ctx, l); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(p.ctx.Err(), context.Canceled) || a.probe() == nil || a.probe().client == p.client || restored.Load() != 2 {
		t.Fatal("restart did not retire the first session")
	}
	if a.core.Configured(p.client, errors.New("late error")) || !a.snapshot().Ready {
		t.Fatal("stale apply changed the new core")
	}
	if _, err := p.client.Health(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("retired client could reach new socket: %v", err)
	}
	a.core.Stop(ctx)
	if a.probe() != nil || a.snapshot().Ready || a.proxyURL() != "" {
		t.Fatal("stopped proxy is still available")
	}
}

func TestFailedListenerBlocksChecksUntilRetry(t *testing.T) {
	mux := http.NewServeMux()
	var calls atomic.Int32
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			fmt.Fprint(w, `{"mixedPort":0,"tunEnabled":false}`)
			return
		}
		fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
	a, l := startupApp(t, mux)
	// Avoid dispatching an OS notification for the intentionally bad apply.
	var initial error
	a.core.OnReady = func(ctx context.Context, c *coreapi.Client) { initial = a.applyTo(ctx, c, false) }
	if err := a.core.Start(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	if initial == nil || a.snapshot().Ready || a.probe() != nil || a.core.Client() != nil || a.core.Control() == nil || a.snapshot().ConfigError == "" {
		t.Fatalf("false ready on failed apply: %+v", a.snapshot())
	}
	if err := a.applyConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !a.snapshot().Ready || a.probe() == nil || l.starts.Load() != 1 || a.snapshot().ConfigError != "" {
		t.Fatalf("retry failed: %+v", a.snapshot())
	}
}

func TestStartupTunFailureKeepsMixedAndAllowsRetry(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			var calls atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"pid":42,"features":1,"privileged":true}`)
			})
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if legacy {
					fmt.Fprint(w, `{"mixedPort":7897}`)
					return
				}
				fmt.Fprintf(w, `{"mixedPort":7897,"tunEnabled":%t}`, n > 1)
			})
			mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"mixed-port":7897,"tun":{"enable":%t}}`, calls.Load() > 1)
			})
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
			a, l := startupApp(t, mux)
			if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.Enabled = true; s.Notifications = false; s.SystemProxy.Enabled = false }); err != nil {
				t.Fatal(err)
			}
			if err := a.core.Start(t.Context(), l); err != nil {
				t.Fatal(err)
			}
			st, p := a.snapshot(), a.probe()
			if p == nil || !st.Ready || st.Tun || st.SystemProxy || st.ConfigError != errTunUnavailable.Error() || a.proxyURL() != "http://127.0.0.1:7897" || !a.settings.Get().Tun.Enabled {
				t.Fatalf("TUN failure took down mixed proxy, disabled the preference or hid the error: %+v", st)
			}
			if _, err := p.client.Proxies(t.Context()); err != nil {
				t.Fatal(err)
			}
			// No retry storm from the next mesh observation.
			a.applyMu.Lock()
			a.lastRoutes.easyTier = &enhance.EasyTier{Mode: "external"}
			a.applyMu.Unlock()
			if err := a.applyTo(t.Context(), nil, true); err != nil || calls.Load() != 1 {
				t.Fatalf("unexpected automatic retry: %v, calls=%d", err, calls.Load())
			}
			if !a.retryMissingTun() {
				t.Fatal("explicit enable would ignore failed TUN")
			}
			a.setTun("quick panel", true)
			if s := a.snapshot(); !s.Ready || !s.Tun || s.SystemProxy || s.ConfigError != "" || l.starts.Load() != 1 || calls.Load() != 2 || p.ctx.Err() == nil {
				t.Fatalf("manual retry failed: %+v", s)
			}
		})
	}
}

func TestStartupProfileSwitchRollbackAndPort(t *testing.T) {
	var a *App
	var calls, selections atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"pid":42,"features":1}`)
	})
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n != 4 && (a.probe() != nil || a.snapshot().Ready || a.core.Client() != nil) {
			t.Errorf("apply %d: checks were allowed through the switch", n)
		}
		if n == 3 {
			http.Error(w, `{"message":"profile rejected"}`, http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `{"mixedPort":%d,"tunEnabled":false}`, a.settings.Get().Clash.MixedPort)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"proxies":{"G":{"type":"Selector","now":"A","all":["A","B"]}}}`)
	})
	mux.HandleFunc("PUT /proxies/G", func(w http.ResponseWriter, r *http.Request) {
		if a.probe() != nil {
			t.Error("selection restoration raced checks")
		}
		selections.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	var l *startupLauncher
	a, l = startupApp(t, mux)
	a.ready = make(chan struct{})
	close(a.ready)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	orig, _ := a.profiles.Current()
	second, err := a.profiles.Create(ctx, profiles.NewProfile{Type: profiles.TypeLocal, Name: "second", Content: "proxies: []\nproxy-groups: []\nrules: [MATCH]\n"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.profiles.SetCurrent(second.UID); err != nil {
		t.Fatal(err)
	}
	a.profiles.RecordSelection("G", "B")
	if err := a.profiles.SetCurrent(orig.UID); err != nil {
		t.Fatal(err)
	}
	if err := a.core.Start(ctx, l); err != nil {
		t.Fatal(err)
	}
	p := a.probe()
	if p == nil {
		t.Fatal("missing initial probe")
	}
	changed := make(chan bool, 4)
	a.profiles.OnChange = func(_ string, content bool) { changed <- content }
	if err := (Profiles{a}).Activate(ctx, second.UID); err != nil {
		t.Fatal(err)
	}
	secondProbe := a.probe()
	if secondProbe == nil || secondProbe.client != p.client || p.ctx.Err() == nil || a.snapshot().ProfileUID != second.UID || selections.Load() != 2 {
		t.Fatalf("bad switch: %+v; restored=%d", a.snapshot(), selections.Load())
	}
	if err := (Profiles{a}).Activate(ctx, orig.UID); err == nil {
		t.Fatal("rejection was swallowed")
	}
	for range 3 {
		select {
		case scheduled := <-changed:
			if scheduled {
				t.Error("activation queued a second apply")
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	cur, _ := a.profiles.Current()
	back := a.probe()
	if cur.UID != second.UID || a.snapshot().ProfileUID != second.UID || secondProbe.ctx.Err() == nil || back == nil || calls.Load() != 4 || a.snapshot().ConfigError != "" {
		t.Fatalf("bad rollback: %+v; applies=%d", a.snapshot(), calls.Load())
	}
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Clash.MixedPort = 8789 }); err != nil {
		t.Fatal(err)
	}
	if err := a.applyConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if back.ctx.Err() == nil || a.proxyURL() != "http://127.0.0.1:8789" || l.starts.Load() != 1 || calls.Load() != 5 {
		t.Fatal("port change kept stale probe or restarted the process")
	}
}

func TestTakeoverKeepsWorkingRouteUntilReplacementConfirmed(t *testing.T) {
	for _, toTun := range []bool{true, false} {
		t.Run(fmt.Sprintf("toTun=%t", toTun), func(t *testing.T) {
			mux := http.NewServeMux()
			var reject atomic.Bool
			var calls atomic.Int32
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"pid":42,"features":1,"privileged":true}`)
			})
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				initial := calls.Add(1) == 1
				tun := (initial && !toTun) || (!initial && toTun && !reject.Load())
				fmt.Fprintf(w, `{"mixedPort":7897,"tunEnabled":%t}`, tun)
			})
			a, l := startupApp(t, mux)
			a.ready = make(chan struct{})
			close(a.ready)
			a.setSysProxy = func(p sysproxy.Proxy) error {
				if p.Enabled && reject.Load() && !toTun {
					return errors.New("system refused takeover")
				}
				return nil
			}
			if _, _, err := a.settings.Update(func(s *config.Settings) { s.SystemProxy.Enabled = toTun; s.Tun.Enabled = !toTun }); err != nil {
				t.Fatal(err)
			}
			if err := a.core.Start(t.Context(), l); err != nil {
				t.Fatal(err)
			}
			patch := map[string]any{"systemProxy": map[string]any{"enabled": !toTun}, "tun": map[string]any{"enabled": toTun}}
			reject.Store(true)
			cur, err := (SettingsService{a}).Patch(t.Context(), patch)
			if s := a.snapshot(); err == nil || !s.Ready || s.SystemProxy != toTun || s.Tun == toTun || (toTun && !cur.SystemProxy.Enabled) || (!toTun && !cur.Tun.Enabled) {
				t.Fatalf("replacement failed but old route was dropped: err=%v, state=%+v", err, s)
			}
			reject.Store(false)
			cur, err = (SettingsService{a}).Patch(t.Context(), patch)
			if s := a.snapshot(); err != nil || !s.Ready || s.SystemProxy == toTun || s.Tun != toTun || cur.Tun.Enabled != toTun || cur.SystemProxy.Enabled == toTun {
				t.Fatalf("retry failed: err=%v, state=%+v", err, s)
			}
		})
	}
}

// A click can arrive while BeginSwitch has temporarily hidden the listener.
// Once the core answers, use the confirmed port even on a pre-commit rejection.
func TestSystemProxyEnableDuringSwitch(t *testing.T) {
	for _, scenario := range []string{"commit", "reject", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			var a *App
			var applies, writes, port atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
			mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
			mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
				if applies.Add(1) == 1 {
					fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
					return
				}
				if a.snapshot().Ready || a.core.Client() != nil {
					t.Error("expected a pending switch")
				}
				if _, err := a.requestSystemProxy(r.Context(), true); err != nil {
					t.Error(err)
				}
				if scenario == "cancel" {
					if _, err := a.requestSystemProxy(r.Context(), false); err != nil {
						t.Error(err)
					}
				}
				if writes.Load() != 0 {
					t.Error("used an unconfirmed listener")
				}
				if scenario == "reject" {
					http.Error(w, `{"message":"port busy"}`, http.StatusBadRequest)
					return
				}
				fmt.Fprint(w, `{"mixedPort":8000,"tunEnabled":false}`)
			})
			var l *startupLauncher
			a, l = startupApp(t, mux)
			a.setSysProxy = func(p sysproxy.Proxy) error {
				writes.Add(1)
				port.Store(int32(p.Port))
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := a.core.Start(ctx, l); err != nil {
				t.Fatal(err)
			}
			if _, _, err := a.settings.Update(func(s *config.Settings) { s.Clash.MixedPort = 8000 }); err != nil {
				t.Fatal(err)
			}
			err := a.applyConfig(ctx)
			want := map[string]int32{"commit": 8000, "reject": 7897, "cancel": 0}[scenario]
			s := a.snapshot()
			if (err != nil) != (scenario == "reject") || !s.Ready || s.SystemProxy != (want != 0) || port.Load() != want || writes.Load() > 1 {
				t.Fatalf("apply err=%v ready=%v proxy=%v port=%d want=%d writes=%d", err, s.Ready, s.SystemProxy, port.Load(), want, writes.Load())
			}
		})
	}
}

func TestProxySwitchUsesLastVerifiedPort(t *testing.T) {
	var a *App
	var calls, live atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
		case 2:
			// The next change arrives while the first one is committing.
			if _, _, err := a.settings.Update(func(s *config.Settings) { s.Clash.MixedPort = 8001 }); err != nil {
				t.Error(err)
			}
			fmt.Fprint(w, `{"mixedPort":8000,"tunEnabled":false}`)
		default:
			http.Error(w, `{"message":"next port refused"}`, http.StatusBadRequest)
		}
	})
	var l *startupLauncher
	a, l = startupApp(t, mux)
	a.setSysProxy = func(p sysproxy.Proxy) error { live.Store(int32(p.Port)); return nil }
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.SystemProxy.Enabled = true }); err != nil {
		t.Fatal(err)
	}
	if err := a.core.Start(t.Context(), l); err != nil || live.Load() != 7897 {
		t.Fatal(err, live.Load())
	}
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Clash.MixedPort = 8000 }); err != nil {
		t.Fatal(err)
	}
	if err := a.applyConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := a.applyConfig(t.Context()); err == nil {
		t.Fatal("expected rejection")
	}
	if st := a.snapshot(); !st.Ready || st.MixedPort != 8000 || live.Load() != 8000 || a.settings.Get().Clash.MixedPort != 8001 {
		t.Fatalf("lost committed listener: system=%d, state=%+v", live.Load(), st)
	}
	// The copy command is another consumer of the port. Changing the shell
	// must not accidentally put a rejected listener back into circulation.
	for _, shell := range []string{"cmd", "powershell", "fish", "nushell", "posix"} {
		if _, _, err := a.settings.Update(func(s *config.Settings) { s.CopyEnvType = shell }); err != nil {
			t.Fatal(err)
		}
		cmd := (AppService{a}).EnvCommand()
		if !strings.Contains(cmd, ":8000") || strings.Contains(cmd, ":8001") {
			t.Errorf("%s command uses unconfirmed listener: %s", shell, cmd)
		}
	}
}

func TestStartupSupervisorAndManualRestart(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`) })
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
	a, l := startupApp(t, mux)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	// Let the real supervisor launch a replacement. Hold its initial apply
	// open while a manual restart arrives, without sleeping or touching the OS.
	entered, resume := make(chan struct{}), make(chan struct{})
	a.core.OnState = func(s coremgr.State) {
		a.updateState(func(st *AppState) { st.Core, st.Ready = s, s.Status == coremgr.StatusRunning })
	}
	a.core.OnReady = func(job context.Context, c *coreapi.Client) {
		if l.starts.Load() == 2 {
			close(entered)
			select {
			case <-resume:
			case <-job.Done():
				return
			}
		}
		a.onCoreReady(job, c)
	}
	if err := a.core.Start(ctx, l); err != nil {
		t.Fatal(err)
	}
	first := a.probe()
	if first == nil {
		t.Fatal("initial startup failed")
	}
	_ = l.active.Load().Stop(ctx)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if first.ctx.Err() == nil || a.probe() != nil || a.core.Client() != nil {
		t.Fatal("supervisor exposed a starting replacement")
	}
	second := l.active.Load()
	if a.core.State().Status != coremgr.StatusStarting {
		t.Fatal("recovery not marked as starting")
	}
	// A required launcher change, unlike repeated user clicks, must run.
	changed := make(chan error, 1)
	go func() { changed <- a.core.Start(ctx, l) }()
	close(resume)
	if err := <-changed; err != nil {
		t.Fatal(err)
	}
	select {
	case <-second.Done():
	default:
		t.Fatal("previous process was not stopped")
	}
	select {
	case <-l.active.Load().Done():
		t.Fatal("stale stop reached the replacement")
	default:
	}
	if p := a.probe(); p == nil || p.client == first.client || l.starts.Load() != 3 || a.snapshot().Core.Restarts != 0 {
		t.Fatalf("unexpected recovery: %+v launches=%d", a.snapshot(), l.starts.Load())
	}
}

func TestStartupOnlyEffectiveRoutesReload(t *testing.T) {
	var calls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
	a, l := startupApp(t, mux)
	if err := a.core.Start(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	p := a.probe()
	if p == nil {
		t.Fatal("no checks")
	}
	// Feed a stored status directly. Do not run a system interface watcher.
	if _, _, err := a.settings.Update(func(st *config.Settings) { st.Tailscale.Mode = "system"; st.Tailscale.Coexist = true }); err != nil {
		t.Fatal(err)
	}
	a.ts.mu.Lock()
	a.ts.status = coreapi.TailscaleStatus{Source: "system", BackendState: "Running", Interface: "utun-test"}
	a.ts.mu.Unlock()
	for range 3 {
		if err := a.applyTo(t.Context(), nil, true); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 || p.ctx.Err() != nil {
		t.Fatalf("wanted one route reload, got %d total applies, checks=%v", calls.Load(), p.ctx.Err())
	}
}

func TestStartupModeChangeAndInFlightChecks(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	mux := http.NewServeMux()
	applying, release := make(chan struct{}), make(chan struct{})
	var applies, patches atomic.Int32
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
	mux.HandleFunc(coreapi.PathApply, func(w http.ResponseWriter, r *http.Request) {
		if applies.Add(1) == 1 {
			close(applying)
			select {
			case <-release:
			case <-ctx.Done():
				return
			}
		}
		fmt.Fprint(w, `{"mixedPort":7897,"tunEnabled":false}`)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"proxies":{}}`) })
	mux.HandleFunc("PATCH "+coreapi.PathGeneral, func(w http.ResponseWriter, r *http.Request) { patches.Add(1); w.WriteHeader(204) })
	entered := make(chan struct{}, 2)
	blocked := func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}
	mux.HandleFunc("/proxies/A/delay", blocked)
	mux.HandleFunc("/traffic", blocked)
	a, l := startupApp(t, mux)
	started, patched := make(chan error, 1), make(chan error, 1)
	go func() { started <- a.core.Start(ctx, l) }()
	select {
	case <-applying:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Clash.Mode = "global" }); err != nil {
		t.Fatal(err)
	}
	go func() { patched <- a.patchMode(ctx) }()
	close(release)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if err := <-patched; err != nil {
		t.Fatal(err)
	}
	if a.snapshot().Mode != "global" || patches.Load() != 1 {
		t.Fatal("mode change was lost during first apply")
	}
	p := a.probe()
	if p == nil {
		t.Fatal("no ready instance")
	}
	errs := make(chan error, 2)
	go func() { _, err := (Proxies{a}).Delay(ctx, "A", ""); errs <- err }()
	go func() { errs <- p.client.StreamTraffic(ctx, func(coreapi.Traffic) { t.Error("unexpected sample") }) }()
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := a.core.Start(ctx, l); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Fatalf("expected revocation, not a timeout result: %v", err)
		}
	}
	if ctx.Err() != nil || a.probe() == nil || p.ctx.Err() == nil {
		t.Fatal("restart did not isolate old requests")
	}
}

func TestStopInterruptsLaunch(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc(coreapi.PathHealth, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"pid":42,"features":1}`) })
	a, l := startupApp(t, mux)
	entered := make(chan struct{})
	a.core.OnReady = func(ctx context.Context, c *coreapi.Client) { close(entered); <-ctx.Done() }
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- a.core.Start(ctx, l) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	a.core.Stop(ctx)
	if err := <-result; !errors.Is(err, context.Canceled) || ctx.Err() != nil || a.core.Control() != nil || a.snapshot().Ready {
		t.Fatalf("stop did not cancel launch: %v", err)
	}
}
