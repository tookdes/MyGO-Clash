package app

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/mygo-clash/mygo-clash/internal/config"
)

func TestParseAirportNetwork(t *testing.T) {
	if got := parseAirportNetwork("Current Wi-Fi Network: Home 5G\n"); got != "Home 5G" {
		t.Fatalf("got %q", got)
	}
	if got := parseAirportNetwork("en1 is not associated with an AirPort network."); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := parseAirportNetwork("** Error: Error obtaining wireless information."); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestWifiDeviceDarwin(t *testing.T) {
	out := "Hardware Port: Wi-Fi\nDevice: en1\nEthernet Address: 1c:f6:4c:4e:e6:67\n\nHardware Port: Ethernet\nDevice: en0\n"
	if got := wifiDeviceDarwin(out); got != "en1" {
		t.Fatalf("got %q", got)
	}
	if got := wifiDeviceDarwin("Hardware Port: Ethernet\nDevice: en0\n"); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestWiFiWatchLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var enabled atomic.Bool
		rules := func() []config.WiFiRule {
			if enabled.Load() {
				return []config.WiFiRule{{SSID: "Home"}}
			}
			return []config.WiFiRule{{}}
		}
		edits := make(chan struct{}, 1)
		feed := &wifiFeed{changed: make(chan struct{}, 1)}
		var opens, closes, calls, reads int
		var ssid = "Home"
		var err error
		feed.read = func(context.Context) (string, error) { reads++; return ssid, err }
		feed.close = func() { closes++ }
		go runWiFi(ctx, edits, rules, func() (*wifiFeed, error) { opens++; return feed, nil }, func(string, *config.WiFiRule) { calls++ })
		synctest.Wait()
		if opens != 0 {
			t.Fatal("opened with blank rules")
		}
		enabled.Store(true)
		edits <- struct{}{}
		synctest.Wait()
		if calls != 1 || reads != 1 {
			t.Fatal(calls, reads)
		}
		for _, step := range []struct {
			ssid       string
			fail, left bool
			want       int
		}{
			{"Home", false, false, 1}, {"", true, false, 1}, {"Home", false, false, 1},
			{"", false, false, 1}, {"Home", false, false, 2}, {"Home", false, true, 3},
			{"Other", false, false, 3}, {"Home", false, false, 4},
		} {
			ssid, err = step.ssid, nil
			if step.fail {
				err = errors.New("unavailable")
			}
			feed.left.Store(step.left)
			edits <- struct{}{}
			synctest.Wait()
			if calls != step.want {
				t.Fatalf("%+v: calls %d", step, calls)
			}
		}
		enabled.Store(false)
		edits <- struct{}{}
		synctest.Wait()
		if closes != opens {
			t.Fatal("rules removed", opens, closes)
		}
		enabled.Store(true)
		edits <- struct{}{}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if closes != opens || calls != 5 {
			t.Fatal("cancel", opens, closes, calls)
		}
	})
}

func TestParseNmcliWiFi(t *testing.T) {
	out := "no:Home\nno:Office\nyes:Cafe \\: with colon\n"
	if got := parseNmcliWiFi(out); got != "Cafe : with colon" {
		t.Fatalf("got %q", got)
	}
	if got := parseNmcliWiFi("no:Home\n"); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestMatchWiFiRule(t *testing.T) {
	rules := []config.WiFiRule{{SSID: "Home"}, {SSID: "Office"}}
	if matchWiFiRule(nil, "Home") != nil {
		t.Fatal("no rules, no match")
	}
	if matchWiFiRule(rules, "") != nil {
		t.Fatal("no network, no match")
	}
	if r := matchWiFiRule(rules, "Office"); r == nil || r.SSID != "Office" {
		t.Fatalf("got %v", r)
	}
	if matchWiFiRule(rules, "Cafe") != nil {
		t.Fatal("matched a network no rule names")
	}
}
