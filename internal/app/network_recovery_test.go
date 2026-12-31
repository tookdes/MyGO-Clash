package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/service"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
	"github.com/mygo-clash/mygo-clash/internal/webrtc"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestWiFiTunRejectionStillSwitchesProxy(t *testing.T) {
	a, _ := wakeApp(t)
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.Enabled = false; s.SystemProxy.Enabled = false }); err != nil {
		t.Fatal(err)
	}
	var probes, writes atomic.Int32
	a.probeService = func(context.Context, string) (service.Status, error) {
		probes.Add(1)
		return service.Status{}, service.ErrNotInstalled
	}
	a.setSysProxy = func(p sysproxy.Proxy) error {
		if p.Enabled {
			writes.Add(1)
		}
		return nil
	}
	if err := a.core.Start(a.ctx, a.coreLauncher("sidecar")); err != nil {
		t.Fatal(err)
	}
	on := true
	a.applyWiFiRule("fixture", &config.WiFiRule{SysProxy: &on, Tun: &on})
	s, st := a.snapshot(), a.settings.Get()
	if !s.Ready || !s.SystemProxy || !st.SystemProxy.Enabled || st.Tun.Enabled || probes.Load() != 1 || writes.Load() != 1 {
		t.Fatalf("live=%v saved=%v tun=%v probes=%d writes=%d", s.SystemProxy, st.SystemProxy.Enabled, st.Tun.Enabled, probes.Load(), writes.Load())
	}
}

func TestServiceAppearedBeforeSwitch(t *testing.T) {
	a, l := wakeApp(t)
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.Tun.Enabled = false }); err != nil {
		t.Fatal(err)
	}
	if err := a.core.Start(a.ctx, a.coreLauncher("sidecar")); err != nil {
		t.Fatal(err)
	}
	l.available.Store(true)
	if a.snapshot().TunAvailable {
		t.Fatal("stale snapshot fixture")
	}
	if _, err := a.switchTakeover(a.ctx, true); err != nil {
		t.Fatal(err)
	}
	if !a.snapshot().Tun || !a.snapshot().Service.Usable() {
		t.Fatal("late helper not detected")
	}
}

func TestServicePollAndWakeSupersession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := &App{ctx: ctx, probeService: wakeService}
		go a.watchServiceAvailability()
		synctest.Wait()
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if !a.snapshot().TunAvailable {
			t.Fatal("helper remained stale")
		}
		a.wakeTimer = time.NewTimer(time.Minute)
		defer a.wakeTimer.Stop()
		tries := 0
		if !a.awaitWakeLink(0, 0, func() bool { tries++; return tries == 3 }) || tries != 3 {
			t.Fatal("did not wait for DHCP", tries)
		}
		if a.awaitWakeLink(0, 0, func() bool { a.tunEpoch.Add(1); return false }) {
			t.Fatal("wake survived a settings change")
		}
	})
}

func TestPolicyFollowsLiveTun(t *testing.T) {
	a, _ := wakeApp(t)
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.WebRTCGuard = true; s.Tun.AutoRoute = true }); err != nil {
		t.Fatal(err)
	}
	policies := make(chan webrtc.Handling, 12)
	a.writeWebRTC = func(h webrtc.Handling, _ string) error { policies <- h; return nil }
	assert := func(want webrtc.Handling) {
		t.Helper()
		select {
		case h := <-policies:
			if h != want {
				t.Fatalf("got %q want %q", h, want)
			}
		case <-time.After(time.Second):
			t.Fatal("missing policy", want)
		}
	}
	a.applyWebRTC(a.settings.Get())
	assert(webrtc.ProxiedOnly)
	if err := a.core.Start(a.ctx, a.coreLauncher("service")); err != nil {
		t.Fatal(err)
	}
	assert(webrtc.PublicOnly)
	c := a.core.Client()
	a.publishTunCheck(c, errors.New("route lost"))
	assert(webrtc.ProxiedOnly)
	a.publishTunCheck(c, nil)
	assert(webrtc.PublicOnly)
	a.core.Stop(a.ctx)
	assert(webrtc.ProxiedOnly)
	st := a.settings.Get()
	st.Tun.AutoRoute = false
	if webrtcHandling(st, true) != webrtc.ProxiedOnly {
		t.Fatal("manual routes cannot establish default route protection")
	}
}

func TestBackgroundPollingResumesAndNudgeStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := idleHub[int]()
		_, end := h.subscribeBackground()
		defer end()
		wait, wake := h.nextPoll()
		if wait != 5*time.Second || wake == nil {
			t.Fatal(wait)
		}
		_, leave := h.Subscribe()
		select {
		case <-wake:
		default:
			t.Fatal("first active listener must wake accounting")
		}
		if wait, w := h.nextPoll(); wait != time.Second || w != nil {
			t.Fatal(wait)
		}
		leave()
		if wait, w := h.nextPoll(); wait != 5*time.Second || w == wake {
			t.Fatal("did not return to idle polling")
		}
		n := new(nudger)
		n.kick()
		n.stop()
		n.kick()
		time.Sleep(12 * time.Second)
		synctest.Wait()
		if n.timer != nil || !n.last.IsZero() {
			t.Fatal("queued sync after shutdown")
		}
	})
}

func TestLocalGeoPolicy(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "geox-url.local.yaml")
	m := yamlx.NewMap()
	if err := applyLocalGeoSources(dir, m); err != nil || m.Has("geox-url") {
		t.Fatal(err)
	}
	for _, bad := range []string{"geosite: http://test.invalid/list", "geosite: https://name:token@test.invalid/list", "secret: https://test.invalid", "geosite: [a]"} {
		if err := os.WriteFile(p, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if err := applyLocalGeoSources(dir, m); err == nil || m.Has("geox-url") {
			t.Fatal("accepted malformed override")
		}
	}
	if err := os.WriteFile(p, []byte("geosite: https://example.invalid/mine.dat"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyLocalGeoSources(dir, m); err != nil || m.Map("geox-url").String("geosite") != "https://example.invalid/mine.dat" {
		t.Fatal(err)
	}
}
