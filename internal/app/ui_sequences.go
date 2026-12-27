package app

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

type sequencesPage struct {
	group string
}

func (m *mainUI) editSequence(group string) {
	m.sequencePage.group = group
	m.navigate("sequences")
}

func (m *mainUI) sequenceFor(profile, group string) coreapi.Sequence {
	for _, r := range m.settingsRead().ProxySequences {
		if r.ProfileUID == profile && r.Group == group {
			if r.IntervalSec <= 0 {
				r.IntervalSec = 30
			}
			if r.TimeoutMs <= 0 {
				r.TimeoutMs = 5000
			}
			if r.MaxFailures <= 0 {
				r.MaxFailures = 2
			}
			if r.RecoverHits <= 0 {
				r.RecoverHits = 2
			}
			return r
		}
	}
	return coreapi.Sequence{ProfileUID: profile, Group: group, IntervalSec: 30, TimeoutMs: 5000, MaxFailures: 2, RecoverHits: 2}
}

func replaceSequence(rules []coreapi.Sequence, r coreapi.Sequence, remove bool) []coreapi.Sequence {
	next := make([]coreapi.Sequence, 0, len(rules)+1)
	for _, old := range rules {
		if old.ProfileUID != r.ProfileUID || old.Group != r.Group {
			next = append(next, old)
		}
	}
	if !remove {
		next = append(next, r)
	}
	return next
}

// Keep the leaf types in sync with mihomo's adapters after LoadBalance.
// Unknown members (including provider placeholders) are never selectable.
func sequenceLeaf(p ProxyItem) bool {
	if p.IsGroup || p.Name == "" {
		return false
	}
	switch strings.ToUpper(p.Name) {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL", "DNS":
		return false
	}
	switch p.Type {
	case "Shadowsocks", "ShadowsocksR", "Snell", "Socks5", "Http", "Vmess", "Vless", "Trojan",
		"Hysteria", "Hysteria2", "WireGuard", "Tuic", "Ssh", "Mieru", "AnyTLS", "Sudoku", "Masque",
		"TrustTunnel", "Naive", "ShadowQuic", "OpenVPN", "Tailscale", "ZeroTier", "EasyTier", "GostRelay":
		return true
	}
	return false
}

// Poll only while an enabled group's header or editor is mounted. Reading
// the status does not request a probe or change the active selection.
func (m *mainUI) sequenceStatus(group string, enabled func() bool) func() coreapi.SequenceStatus {
	status := ui.NewSignalFunc(coreapi.SequenceStatus{}, nil)
	active := ui.NewMemo(enabled)
	uid := ui.NewMemo(func() string { return m.stateRead().ProfileUID })
	ui.Effect(func() {
		profile := uid.Get()
		win := m.window()
		if !active.Get() || win == nil {
			return
		}
		ctx, cancel := context.WithCancel(m.a.ctx)
		ui.OnCleanup(cancel)
		go func() {
			for ctx.Err() == nil {
				var result coreapi.SequenceStatus
				if client, err := m.a.core.Must(); err == nil {
					req, stop := context.WithTimeout(ctx, 3*time.Second)
					all, err := client.Sequences(req)
					stop()
					if err == nil {
						for _, s := range all {
							if s.Group == group {
								result = s
								break
							}
						}
					}
				}
				win.Update(func() {
					if ctx.Err() == nil && m.stateRead().ProfileUID == profile {
						status.Set(result)
					}
				})
				select {
				case <-ctx.Done():
					return
				case <-time.After(3 * time.Second):
				}
			}
		}()
	})
	return status.Get
}

func (m *mainUI) probeSequence(group string) func() error {
	return func() error {
		client, err := m.a.core.Must()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(m.a.ctx, 5*time.Second)
		defer cancel()
		return client.ProbeSequence(ctx, group)
	}
}

func (m *mainUI) sequenceSummary(s coreapi.SequenceStatus) string {
	if s.Current != "" {
		return m.T("seq.active") + " · " + s.Current
	}
	if s.Reason == "unavailable" {
		return m.T("seq.unavailable")
	}
	return m.T("seq.pending")
}

func (m *mainUI) sequencesView() {
	reload := m.loadProxies()
	selected := ui.NewSignal(m.sequencePage.group)
	profile := func() string { return m.stateRead().ProfileUID }
	groups := ui.NewMemoFunc(func() []string {
		view := m.proxies.viewSig.Get()
		var names []string
		for _, g := range view.Groups {
			if g.Type == "Selector" {
				names = append(names, g.Name)
			}
		}
		if g := view.Global; g != nil && g.Type == "Selector" {
			names = append(names, g.Name)
		}
		// Keep orphaned rules accessible for deletion after a profile update.
		for _, r := range m.settingsRead().ProxySequences {
			if r.ProfileUID == profile() && !slices.Contains(names, r.Group) {
				names = append(names, r.Group)
			}
		}
		return names
	}, nil)
	group := func() string {
		names := groups.Get()
		if slices.Contains(names, selected.Get()) {
			return selected.Get()
		}
		if len(names) > 0 {
			return names[0]
		}
		return ""
	}
	m.header(func() string { return m.T("seq.title") }, func() {
		m.spinButton("reload", icRefreshCw, locales.CommonRefresh, m.proxies.loadingSig).OnClick(reload)
	})
	ui.ScrollView().Key("sequences").Style(style.Grow(1), style.Padding(0, 22, 22)).Children(func() {
		formColumn().Children(func() {
			m.selectOf(group, groups.Get, groups.Get, 280, func(name string) {
				m.sequencePage.group = name
				selected.Set(name)
			})
			ui.DynamicOn(func() [2]string { return [2]string{profile(), group()} }, func(key [2]string) {
				if key[1] == "" {
					m.empty(locales.ProxiesNoGroups, nil)
					return
				}
				m.sequenceEditor(key[0], key[1])
			})
		})
	})
}

func (m *mainUI) sequenceEditor(profile, group string) {
	r := ui.Untrack(func() coreapi.Sequence { return m.sequenceFor(profile, group) })
	enabled, closeOld := ui.NewSignal(r.Enabled), ui.NewSignal(r.CloseOnSwitch)
	address := ui.NewSignal(r.TestURL)
	order := ui.NewSignalFunc(slices.Clone(r.Order), nil)
	live := func() bool { return m.sequenceFor(profile, group).Enabled }
	status := m.sequenceStatus(group, live)
	members := ui.NewMemoFunc(func() []string {
		v := m.proxies.viewSig.Get()
		g := v.Global
		for i := range v.Groups {
			if v.Groups[i].Name == group {
				g = &v.Groups[i]
				break
			}
		}
		if g == nil || g.Name != group || g.Type != "Selector" {
			return nil
		}
		var names []string
		seen := make(map[string]bool)
		for _, p := range g.All {
			if sequenceLeaf(p) && !seen[p.Name] {
				names = append(names, p.Name)
				seen[p.Name] = true
			}
		}
		return names
	}, nil)
	m.banner("info", func() string { return m.T("seq.hint") }, nil)
	ui.Show(live, func() {
		m.banner("info", func() string { return m.sequenceSummary(status()) }, func() {
			m.button("probe", m.T("seq.probe"), icZap, "ghost").OnClick(func() {
				m.run(locales.ProxiesTestFailed(), m.probeSequence(group), nil)
			})
		})
	})
	fields := []struct {
		key  string
		dest *int
		text *ui.Signal[string]
	}{
		{"seq.interval", &r.IntervalSec, nil}, {"seq.timeout", &r.TimeoutMs, nil},
		{"seq.failures", &r.MaxFailures, nil}, {"seq.recovery", &r.RecoverHits, nil},
	}
	m.section("options", group, func() {
		m.setting("on", m.T("seq.enabled"), "", func() { ui.Switch(enabled, "").Key("enabled") })
		m.setting("close", m.T("seq.close"), "", func() { ui.Switch(closeOld, "").Key("closeOld") })
		m.setting("url", m.T("seq.url"), "", func() {
			ui.TextInput(address).Placeholder("https://www.gstatic.com/generate_204").Key("address").Style(style.Width(280))
		})
		for i := range fields {
			f := &fields[i]
			f.text = ui.NewSignal(strconv.Itoa(*f.dest))
			m.setting(f.key, m.T(f.key), "", func() {
				ui.TextInput(f.text).Key(f.key).Style(style.Width(90))
			})
		}
	})
	ui.Row().Style(style.Gap(8), style.Align(style.Center)).Children(func() {
		commit := func(remove bool) {
			if m.stateRead().ProfileUID != profile {
				return
			}
			m.set("proxySequences", replaceSequence(m.settingsRead().ProxySequences, r, remove))
			m.navigate("groups")
		}
		m.button("delete", locales.CommonDelete, icTrash2, "danger").OnClick(func() { commit(true) })
		ui.Spacer()
		m.button("cancel", locales.CommonCancel, nil, "ghost").OnClick(func() { m.navigate("groups") })
		m.button("save", locales.CommonSave, nil, "primary").Disabled(func() bool {
			return enabled.Get() && len(order.Get()) == 0
		}).OnClick(func() {
			r.Enabled, r.CloseOnSwitch = enabled.Peek(), closeOld.Peek()
			r.TestURL, r.Order = strings.TrimSpace(address.Peek()), slices.Clone(order.Peek())
			u, err := url.Parse(r.TestURL)
			valid := r.TestURL == "" || (err == nil && u.User == nil && u.Hostname() != "" && (u.Scheme == "https" || u.Scheme == "http"))
			for _, f := range fields {
				n, err := strconv.Atoi(strings.TrimSpace(f.text.Peek()))
				valid = valid && err == nil && n > 0
				*f.dest = n
			}
			if !valid || r.IntervalSec > 86400 || r.TimeoutMs > 60000 {
				m.notice(Notice{Level: "error", Message: m.T("seq.invalid")})
				return
			}
			commit(false)
		})
	})
	m.sequenceNodes(order, members.Get, status)
}

func (m *mainUI) sequenceNodes(order *ui.Signal[[]string], members func() []string, status func() coreapi.SequenceStatus) {
	key := func(name string) string { return name }
	m.section("order", m.T("seq.order"), func() {
		ui.For(order.Get, key, func(name string) {
			index := func() int { return slices.Index(order.Get(), name) }
			move := func(offset int) {
				next := slices.Clone(order.Peek())
				i := slices.Index(next, name)
				j := i + offset
				if i >= 0 && j >= 0 && j < len(next) {
					next[i], next[j] = next[j], next[i]
					order.Set(next)
				}
			}
			ui.Row().Key(name).Style(style.Padding(6, 14), style.Gap(8), style.Align(style.Center)).Children(func() {
				ui.Checkbox(ui.NewSignal(true), name).Key("check").Style(style.Grow(1), style.Basis(0)).OnChange(func() {
					order.Set(slices.DeleteFunc(slices.Clone(order.Peek()), func(n string) bool { return n == name }))
				})
				ui.Text(func() string {
					if !slices.Contains(members(), name) {
						return m.T("seq.missing")
					}
					s := status()
					for _, node := range s.Nodes {
						if node.Name != name {
							continue
						}
						if !node.Present {
							return m.T("seq.missing")
						}
						if node.Failures > 0 {
							return locales.CommonTimeout() + " × " + itoa(node.Failures)
						}
						if node.Healthy {
							return itoa(node.DelayMs) + " ms · ✓ " + itoa(node.Hits)
						}
					}
					return "—"
				}).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
				m.iconButton("up", icArrowUp, m.T("seq.up")).Disabled(func() bool { return index() <= 0 }).OnClick(func() { move(-1) })
				m.iconButton("down", icArrowDown, m.T("seq.down")).Disabled(func() bool { return index() >= len(order.Get())-1 }).OnClick(func() { move(1) })
			})
		})
	})
	query, limit := ui.NewSignal(""), ui.NewSignal(60)
	available := ui.NewMemoFunc(func() []string {
		q := strings.ToLower(strings.TrimSpace(query.Get()))
		selected := make(map[string]bool)
		for _, name := range order.Get() {
			selected[name] = true
		}
		var names []string
		for _, name := range members() {
			if !selected[name] && strings.Contains(strings.ToLower(name), q) {
				names = append(names, name)
			}
		}
		return names
	}, nil)
	m.section("members", m.T("seq.available"), func() {
		ui.SearchField(query).Placeholder(locales.ProxiesSearch).Key("search")
		ui.For(func() []string {
			names := available.Get()
			return names[:min(len(names), limit.Get())]
		}, key, func(name string) {
			ui.Checkbox(ui.NewSignal(false), name).Key(name).Style(style.Padding(8, 14)).OnChange(func() {
				if slices.Contains(members(), name) && !slices.Contains(order.Peek(), name) {
					order.Set(append(slices.Clone(order.Peek()), name))
				}
			})
		})
		ui.Show(func() bool { return len(available.Get()) > limit.Get() }, func() {
			m.button("more", m.T("seq.more"), nil, "ghost").OnClick(func() { limit.Set(limit.Peek() + 60) })
		})
	})
}
