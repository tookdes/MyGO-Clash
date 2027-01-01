package app

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/config"
)

// The parsers of each system's answer, platform-neutral so the tests see
// them everywhere. The readers live in the wifi_*.go of their platform.

// wifiDeviceDarwin finds the device of the Wi-Fi port, en1 rather than en0
// more often than one would think.
func wifiDeviceDarwin(hardwarePorts string) string {
	lines := strings.Split(hardwarePorts, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "Hardware Port: Wi-Fi" && i+1 < len(lines) {
			fields := strings.Fields(lines[i+1])
			if len(fields) == 2 && fields[0] == "Device:" {
				return fields[1]
			}
		}
	}
	return ""
}

// parseAirportNetwork reads the answer of -getairportnetwork: the network's
// name after "Current Wi-Fi Network: ", and nothing when not associated.
func parseAirportNetwork(out string) string {
	line := strings.TrimSpace(out)
	const prefix = "Current Wi-Fi Network: "
	if strings.HasPrefix(line, prefix) {
		return strings.TrimSpace(strings.TrimPrefix(line, prefix))
	}
	return ""
}

// parseNmcliWiFi reads the ssid of the active network: the line that starts
// with "yes:", unescaping the colons nmcli escapes.
func parseNmcliWiFi(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "yes:") {
			continue
		}
		ssid := strings.TrimPrefix(line, "yes:")
		ssid = strings.ReplaceAll(ssid, `\:`, ":")
		ssid = strings.ReplaceAll(ssid, `\\`, `\`)
		return strings.TrimSpace(ssid)
	}
	return ""
}

// The desktop process has one settings store. Coalesce edits; the watcher
// always reads the latest rules and never runs actions on the setter's stack.
var wifiRuleChanges = make(chan struct{}, 1)

func wifiRulesChanged() {
	select {
	case wifiRuleChanges <- struct{}{}:
	default:
	}
}

type wifiFeed struct {
	changed chan struct{}
	left    atomic.Bool // keep a disconnect even when a quick rejoin coalesces
	read    func(context.Context) (string, error)
	close   func()
	poll    time.Duration // only platforms without native events
}

func (a *App) watchWiFi() {
	go runWiFi(a.ctx, wifiRuleChanges, func() []config.WiFiRule {
		return a.settings.Get().WiFiRules
	}, openWiFi, a.applyWiFiRule)
}

func runWiFi(ctx context.Context, edits <-chan struct{}, rules func() []config.WiFiRule, open func() (*wifiFeed, error), apply func(string, *config.WiFiRule)) {
	var feed *wifiFeed
	var events <-chan struct{}
	var timer <-chan time.Time
	last := ""
	retry := time.Second
	stop := func() {
		if feed != nil {
			feed.close()
			feed, events = nil, nil
		}
	}
	defer stop()
	for ctx.Err() == nil {
		timer = nil
		if !hasWiFiRules(rules()) {
			stop()
			last, retry = "", time.Second
		} else {
			var err error
			if feed == nil {
				feed, err = open()
			}
			if err == nil {
				events = feed.changed
				if feed.left.Swap(false) {
					last = ""
				}
				var ssid string
				ssid, err = feed.read(ctx)
				if err == nil && ctx.Err() == nil {
					retry = time.Second
					if ssid != last {
						last = ssid // a confirmed disconnect re-arms the rule
						if rule := matchWiFiRule(rules(), ssid); rule != nil {
							apply(ssid, rule)
						}
					}
					if feed.poll > 0 {
						timer = time.After(feed.poll)
					}
				}
			}
			if err != nil {
				// A failed read is not a disconnect. Reopen stale service
				// handles with backoff, without replaying the previous rule.
				stop()
				timer = time.After(retry)
				retry = min(retry*2, time.Minute)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-edits:
		case <-events:
		case <-timer:
		}
	}
}

func hasWiFiRules(rules []config.WiFiRule) bool {
	for _, r := range rules {
		if r.SSID != "" {
			return true
		}
	}
	return false
}

// matchWiFiRule finds the rule of a network, the first that names it.
func matchWiFiRule(rules []config.WiFiRule, ssid string) *config.WiFiRule {
	if ssid == "" {
		return nil
	}
	for i := range rules {
		if rules[i].SSID == ssid {
			return &rules[i]
		}
	}
	return nil
}

// applyWiFiRule runs the actions of a rule: the profile to switch to, the
// system proxy and TUN to turn on or off, the mode to set. The proxy and
// TUN go through the settings, whose paths apply them; a TUN the service
// cannot carry is undone there, with its notice.
func (a *App) applyWiFiRule(ssid string, r *config.WiFiRule) {
	ctx := a.ctx
	if ctx.Err() != nil {
		return
	}
	var parts []string
	if r.ProfileUID != "" {
		if err := (Profiles{a}).Activate(from(ctx, "wifi"), r.ProfileUID); err == nil {
			parts = append(parts, tr(a, "profile"))
		}
	}
	if r.SysProxy != nil || r.Tun != nil {
		_, err := a.updateSettings(from(ctx, "wifi"), func(s *config.Settings) {
			if r.SysProxy != nil {
				s.SystemProxy.Enabled = *r.SysProxy
			}
			if r.Tun != nil {
				s.Tun.Enabled = *r.Tun
			}
		})
		if err != nil {
			a.notifyErr("settings/network", tr(a, "applyFailed"), err)
		} else {
			if r.SysProxy != nil {
				parts = append(parts, tr(a, "systemProxy"))
			}
			if r.Tun != nil {
				parts = append(parts, tr(a, "tun"))
			}
		}
	}
	if r.Mode != "" {
		a.setMode("wifi", r.Mode)
		parts = append(parts, tr(a, r.Mode))
	}
	if len(parts) == 0 {
		return
	}
	a.notify(Notice{Level: "info", Message: fmt.Sprintf(tr(a, "wifiApplied"), ssid) + " · " + strings.Join(parts, " · ")})
}
