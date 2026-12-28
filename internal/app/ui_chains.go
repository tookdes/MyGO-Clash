package app

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
)

// Poll the private controller only while this tab is mounted. These two GETs
// never update a provider or probe a remote server. A new apply cancels both.
func (m *mainUI) chainsView() {
	refresh := ui.NewSignal(0)
	busy := ui.NewSignal(false)
	live := ui.NewSignal[*chainSnapshot](nil)
	running := ui.NewMemo(func() bool { return m.stateRead().Core.Status == coremgr.StatusRunning })
	base := ui.NewMemo(func() *chainSnapshot {
		_ = m.runtimeSig.Get()
		return makeChainSnapshot(m.a.runtimeConfig(), nil, nil)
	})
	ui.Effect(func() {
		rt := base.Get().runtime
		_ = m.selectionSig.Get()
		_ = refresh.Get()
		win := m.window()
		if !running.Get() || win == nil || rt == nil {
			return
		}
		ctx, cancel := context.WithCancel(m.a.ctx)
		ui.OnCleanup(cancel)
		go func() {
			for ctx.Err() == nil && m.window() == win {
				var all map[string]coreapi.Proxy
				var providers map[string]coreapi.ProxyProvider
				if c, err := m.a.core.Must(); err == nil {
					req, stop := context.WithTimeout(ctx, 6*time.Second)
					all, err = c.Proxies(req)
					if err == nil {
						providers, _ = c.ProxyProviders(req)
					}
					stop()
				}
				if ctx.Err() != nil || m.a.runtimeConfig() != rt || m.window() != win {
					return
				}
				snap := makeChainSnapshot(rt, all, providers)
				win.Update(func() {
					if ctx.Err() == nil && m.window() == win && m.a.runtimeConfig() == rt {
						live.Set(snap)
						busy.Set(false)
					}
				})
				select {
				case <-ctx.Done():
					return
				case <-time.After(12 * time.Second):
				}
			}
		}()
	})
	current := ui.NewMemo(func() *chainSnapshot {
		if l := live.Get(); running.Get() && l != nil && l.runtime == base.Get().runtime {
			return l
		}
		return base.Get()
	})
	m.chainPanel(current.Get, busy, func() {
		if running.Get() && base.Get().runtime != nil {
			busy.Set(true)
			refresh.Update(incInt)
		}
	})
}

type chainDraft struct {
	index    int
	rule     config.ProxyChain
	profile  string
	previous []config.ProxyChain
}

func (m *mainUI) chainPanel(snapshot func() *chainSnapshot, busy *ui.Signal[bool], refresh func()) {
	query, limit := ui.NewSignal(""), ui.NewSignal(8)
	open := ui.NewSignal(false)
	var draft chainDraft
	profile := func() string {
		if rt := snapshot().runtime; rt != nil {
			if selected := m.pvRead().Current; selected != "" && selected != rt.ProfileUID {
				return ""
			}
			return rt.ProfileUID
		}
		return ""
	}
	edit := func(i int, name string) {
		uid := profile()
		if uid == "" {
			return
		}
		rules := m.settingsRead().ProxyChains
		r := config.ProxyChain{Enabled: true, ProfileUID: uid}
		if i >= 0 {
			if i >= len(rules) {
				return
			}
			r = rules[i]
		} else if name != "" {
			r.Match = "^" + regexp.QuoteMeta(name) + "$"
			if j, ok := snapshot().runtime.Chains.Owner[name]; ok && j < len(rules) && rules[j].Match == r.Match && rules[j].ProfileUID == uid {
				i, r = j, rules[j]
			} else {
				r.Through = snapshot().nodes[chainKey{"", name}].via
			}
		}
		draft = chainDraft{index: i, rule: r, profile: uid, previous: slices.Clone(rules)}
		open.Set(true)
	}
	m.header(locales.SettingsChain, func() {
		m.spinButton("reload", icRefreshCw, locales.CommonRefresh, busy).OnClick(refresh)
		m.button("add-chain", locales.ChainNew, icPlus, "primary").Disabled(func() bool { return profile() == "" }).OnClick(func() { edit(-1, "") })
	})
	filtered := ui.NewMemoFunc(func() []chainRow {
		q := strings.ToLower(strings.TrimSpace(query.Get()))
		if q == "" {
			return snapshot().rows
		}
		var rows []chainRow
		for _, r := range snapshot().rows {
			if r.matches(q) {
				rows = append(rows, r)
			}
		}
		return rows
	}, nil).Get
	ui.ScrollView().Key("chains").TrackScroll(m.keepScroll("chains")).Style(style.Grow(1), style.Padding(0, 22, 22)).Children(func() {
		formColumn().Children(func() {
			ui.Show(func() bool { return profile() == "" }, func() { m.banner("info", locales.ChainNoProfile, nil) }, func() {
				ui.Show(func() bool { return !snapshot().live }, func() { m.banner("warning", locales.ChainUnavailable, nil) })
			})
			ui.Column().Style(style.Gap(10)).Children(func() {
				ui.Row().Style(style.Align(style.Center), style.Gap(10), style.Wrap(true)).Children(func() {
					ui.Text(locales.ChainRoutes).Style(style.FontSize(15), style.FontWeight(650))
					m.badge(func() string { return itoa(len(filtered())) }, "info")
					ui.Spacer()
					ui.SearchField(query).Placeholder(locales.ChainSearch).Key("chain-search").Style(style.Width(260))
				})
				m.rows("chain-routes", func() {
					ui.Show(func() bool { return len(filtered()) == 0 }, func() {
						ui.Text(func() string {
							if len(snapshot().rows) > 0 {
								return locales.StatsNoMatches()
							}
							return locales.ChainNone()
						}).Style(style.Padding(18), style.TextColor(style.Palette.TextMuted), style.FontSize(13))
					})
					ui.For(func() []chainRow { rows := filtered(); return rows[:min(len(rows), limit.Get())] }, func(r chainRow) chainRow { return r }, func(r chainRow) {
						m.chainRoute(r, snapshot, func() { edit(-1, r.key.name) })
					})
					ui.Show(func() bool { return len(filtered()) > limit.Get() }, func() {
						m.button("more-chains", locales.ChainMore, nil, "ghost").OnClick(func() { limit.Set(limit.Peek() + 40) })
					})
				})
			})
			m.chainRuleList(snapshot, profile, edit)
		})
	})
	m.modal("chain-editor", open, func() { m.chainEditor(draft, open, snapshot) })
}

func (m *mainUI) chainRoute(r chainRow, snapshot func() *chainSnapshot, edit func()) {
	ui.Row().Key(r.key).Style(style.Align(style.Center), style.Padding(12, 16), style.Gap(10)).Children(func() {
		ui.Box().Style(style.Width(32), style.Height(32), style.Radius(10), style.Background(m.cAccentSofter), style.Align(style.Center), style.Justify(style.Center)).Children(func() {
			ui.Icon(icWaypoints).Style(style.FontSize(17), style.TextColor(m.cAccentFg))
		})
		ui.Column().Style(style.Grow(1), style.Basis(0), style.MinWidth(0), style.Gap(5)).Children(func() {
			ui.Row().Style(style.Align(style.Center), style.Gap(8), style.Wrap(true)).Children(func() {
				name := r.key.name
				if name == "" {
					name = r.key.provider
				}
				ui.Text(name).Style(style.FontWeight(650), style.FontSize(13.5), style.SingleLine(true)).Tooltip(name)
				tone := ""
				if r.source == "chainLocal" || r.source == "chainOverride" {
					tone = "info"
				}
				m.badge(func() string { return m.T(r.source) }, tone)
				if r.issue != "" {
					m.badge(func() string { return m.T(r.issue) }, "warning")
				}
			})
			if r.path != "" {
				path := func() string { return locales.ChainDevice() + "  →  " + r.path }
				ui.Text(path).Style(style.FontSize(13), style.TextColor(m.cAccentFg), style.SingleLine(true)).Tooltip(func() string { return locales.ChainPath() + " · " + path() })
			}
			if r.groups != "" || r.original != "" || r.path == "" || r.key.provider != "" {
				detail := func() string {
					var items []string
					if r.key.provider != "" && r.key.name != "" {
						items = append(items, r.key.provider)
					}
					if r.groups != "" {
						items = append(items, locales.ChainGroup()+" · "+r.groups)
					} else if r.path == "" && r.via != "" {
						items = append(items, locales.SettingsChainThrough()+" · "+r.via)
					}
					if r.original != "" {
						items = append(items, locales.ChainOriginal()+" · "+r.original)
					}
					return strings.Join(items, "    /    ")
				}
				ui.Text(detail).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted), style.SingleLine(true)).Tooltip(detail)
			}
		})
		if r.path != "" && r.issue == "" && r.key.name != "" {
			m.chainProbe(r, snapshot)
		}
		if r.editable {
			m.iconButton("override", icPencil, locales.ChainOverrideAction).OnClick(edit)
		}
	})
}

// A URL test on the exit uses that adapter's own dialer-proxy chain. Never
// test another member, the whole provider, or the front alone as a substitute.
func (m *mainUI) chainProbe(r chainRow, snapshot func() *chainSnapshot) {
	busy, delay := ui.NewSignal(false), ui.NewSignal(-1)
	var cancel context.CancelFunc
	ui.OnCleanup(func() {
		if cancel != nil {
			cancel()
		}
	})
	ui.Show(func() bool { return delay.Get() >= 0 }, func() {
		ui.Text(func() string {
			if delay.Get() == 0 {
				return locales.CommonTimeout()
			}
			return itoa(delay.Get()) + " ms"
		}).Style(style.FontSize(12), style.TextColor(m.cText2))
	})
	ui.Show(func() bool { return snapshot().live }, func() {
		m.spinButton("chain-test", icZap, locales.ProxiesTestGroup, busy).OnClick(func() {
			win := m.window()
			rt := snapshot().runtime
			if win == nil || busy.Peek() || m.a.runtimeConfig() != rt {
				return
			}
			p := m.a.probe()
			if p == nil {
				return
			}
			c := p.client
			u, timeout := m.a.testURL("")
			ctx, stop := context.WithTimeout(p.ctx, timeout+time.Second)
			cancel = stop
			busy.Set(true)
			go func() {
				var d int
				if r.key.provider == "" {
					d, _ = c.ProxyDelay(ctx, r.key.name, u, timeout)
				} else {
					d, _ = c.ProviderProxyDelay(ctx, r.key.provider, r.key.name, u, timeout)
				}
				if win.IsDestroyed() {
					stop()
					return
				}
				win.Update(func() {
					defer stop()
					if m.window() != win {
						return
					}
					busy.Set(false)
					if ctx.Err() != context.Canceled && p.ctx.Err() == nil && m.a.runtimeConfig() == rt {
						delay.Set(d)
					}
				})
			}()
		})
	})
}

func (m *mainUI) chainRuleList(snapshot func() *chainSnapshot, profile func() string, edit func(int, string)) {
	type entry struct {
		index  int
		rule   config.ProxyChain
		status string
	}
	entries := ui.NewMemoFunc(func() []entry {
		uid := profile()
		rules := m.settingsRead().ProxyChains
		var rows []entry
		if len(rules) == 0 {
			return rows
		}
		s := snapshot()
		var plan enhance.ChainPlan
		if s.runtime != nil {
			// Do not claim a rule was suppressed when a provider changed
			// after apply. The route above carries the live risk warning.
			plan = s.runtime.Chains.Catalog.Plan(uid, chainRules(rules))
		} else {
			plan = s.catalog.Plan(uid, chainRules(rules))
		}
		for i, r := range rules {
			if r.ProfileUID != "" && r.ProfileUID != uid {
				continue
			}
			status := ""
			if !r.Enabled {
				status = locales.ChainDisabled()
			} else {
				status = chainReportText(plan.Reports[i])
			}
			rows = append(rows, entry{i, r, status})
		}
		return rows
	}, nil)
	m.section("local-chains", locales.ChainLocal, func() {
		ui.For(entries.Get, func(e entry) entry { return e }, func(e entry) {
			r, i := e.rule, e.index
			change := func(remove, enabled bool) {
				cur := m.settingsRead().ProxyChains
				if i >= len(cur) || cur[i] != r {
					return
				}
				next := slices.Clone(cur)
				if remove {
					next = slices.Delete(next, i, i+1)
				} else {
					next[i].Enabled = enabled
				}
				m.set("proxyChains", next)
			}
			ui.Row().Key(i).Style(style.Padding(10, 14), style.Align(style.Center), style.Gap(10)).Children(func() {
				on := ui.NewSignal(r.Enabled)
				ui.Switch(on, "").Key("enabled").Label(r.Match).OnChange(func() { change(false, on.Peek()) })
				ui.Column().Style(style.Gap(4), style.Grow(1), style.Basis(0), style.MinWidth(0)).Children(func() {
					label := r.Through + "  →  " + r.Match
					ui.Text(label).Style(style.FontSize(13), style.FontWeight(600), style.SingleLine(true)).Tooltip(label)
					scope := locales.ChainScope()
					if r.ProfileUID == "" {
						scope = locales.ChainGlobal()
					}
					ui.Text(scope+"   ·   "+e.status).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
				})
				m.iconButton("edit", icPencil, locales.ChainEdit).OnClick(func() { edit(i, "") })
				m.iconButton("delete", icTrash2, locales.CommonDelete).OnClick(func() { change(true, false) })
			})
		})
		m.setting("add", locales.SettingsChainMatch, locales.ChainPrecedence, func() {
			m.button("new", locales.SettingsChainAdd, icPlus, "ghost").Disabled(func() bool { return profile() == "" }).OnClick(func() { edit(-1, "") })
		})
	})
}

func chainReportText(r enhance.ChainReport) string {
	var parts []string
	if r.Literal {
		parts = append(parts, locales.ChainInvalid())
	}
	if r.Missing {
		parts = append(parts, locales.ChainMissing())
	}
	if r.Matched == 0 {
		parts = append(parts, locales.ChainNoMatch())
	} else {
		parts = append(parts, locales.ChainPreview()+" · "+itoa(r.Matched))
	}
	if r.Protected > 0 {
		parts = append(parts, locales.ChainProtected()+" · "+itoa(r.Protected))
	}
	if r.Blocked > 0 {
		parts = append(parts, locales.ChainBlocked()+" · "+itoa(r.Blocked))
	}
	if r.Applied > 0 && r.Applied != r.Matched {
		parts = append(parts, locales.CommonOn()+" · "+itoa(r.Applied))
	}
	if r.Same > 0 {
		parts = append(parts, locales.ChainRedundant()+" · "+itoa(r.Same))
	}
	return strings.Join(parts, "    /    ")
}

func (m *mainUI) chainEditor(d chainDraft, open *ui.Signal[bool], snapshot func() *chainSnapshot) {
	match, through := ui.NewSignal(d.rule.Match), ui.NewSignal(d.rule.Through)
	global := ui.NewSignal(d.rule.ProfileUID == "")
	replace := ui.NewSignal(d.rule.Replace && d.rule.ProfileUID != "")
	on := ui.NewSignal(d.rule.Enabled)
	next := func() []config.ProxyChain {
		r := config.ProxyChain{Match: match.Get(), Through: through.Get(), Enabled: on.Get()}
		if !global.Get() {
			r.ProfileUID = d.profile
			r.Replace = replace.Get()
		}
		rules := slices.Clone(d.previous)
		if d.index < 0 {
			return append(rules, r)
		}
		rules[d.index] = r
		return rules
	}
	type dryRun struct {
		enhance.ChainReport
		path string
	}
	preview := ui.NewMemoFunc(func() dryRun {
		rules := chainRules(next())
		i := d.index
		if i < 0 {
			i = len(rules) - 1
		}
		rules[i].Enabled = true
		plan := snapshot().catalog.Plan(d.profile, rules)
		r := dryRun{ChainReport: plan.Reports[i]}
		if through.Get() == "" {
			r.Missing = false
		}
		if len(r.Examples) > 0 && through.Get() != "" && !r.Missing {
			n := r.Examples[0]
			if plan.Fronts[n] != "" {
				r.path, _, _ = snapshot().resolveWith(chainKey{"", n}, plan.Fronts)
			}
		}
		return r
	}, nil)
	options := ui.NewMemoFunc(func() []string {
		c := snapshot().catalog
		values := append([]string{""}, slices.Sorted(maps.Keys(c.Groups))...)
		values = append(values, c.Names...)
		if d.rule.Through != "" && !slices.Contains(values, d.rule.Through) {
			values = append(values, d.rule.Through)
		}
		return values
	}, nil)
	labels := func() []string { v := slices.Clone(options.Get()); v[0] = locales.ChainPick(); return v }
	invalid := func() bool {
		s := snapshot()
		if selected := m.pvRead().Current; selected != "" && selected != d.profile {
			return true
		}
		if s.runtime == nil || d.profile == "" || s.runtime.ProfileUID != d.profile || !slices.Equal(d.previous, m.settingsRead().ProxyChains) {
			return true
		}
		r := preview.Get()
		return strings.TrimSpace(match.Get()) == "" || through.Get() == "" || (on.Get() && (r.Missing || (r.Blocked > 0 && r.Applied == 0)))
	}
	ui.Column().Style(style.Width(570), style.Gap(13)).Children(func() {
		title := locales.ChainNew
		if d.index >= 0 {
			title = locales.ChainEdit
		}
		ui.Text(title).Style(style.FontSize(17), style.FontWeight(650))
		ui.Text(locales.SettingsChainMatch).Style(style.FontSize(12), style.TextColor(m.cText2))
		ui.TextInput(match).Placeholder(locales.SettingsChainMatch).Key("match").Style(style.Width(style.Fill))
		m.rows("chain-options", func() {
			m.setting("through", locales.SettingsChainThrough, "", func() { m.selectOf(through.Get, options.Get, labels, 260, func(s string) { through.Set(s) }) })
			m.setting("scope", locales.ChainGlobal, "", func() {
				ui.Switch(global, "").Key("global").Label(locales.ChainGlobal).OnChange(func() { replace.Set(false) })
			})
			ui.Show(func() bool { return !global.Get() }, func() {
				m.setting("replace", locales.ChainReplace, locales.ChainReplaceHint, func() { ui.Switch(replace, "").Key("allow-replace").Label(locales.ChainReplace) })
			})
		})
		ui.Column().Style(style.Padding(12), style.Background(m.cAccentSofter), style.Radius(10), style.Gap(6)).Children(func() {
			ui.Text(func() string { return chainReportText(preview.Get().ChainReport) }).Style(style.FontSize(12.5), style.FontWeight(600), style.TextColor(m.cAccentFg))
			ui.Show(func() bool { return preview.Get().path != "" }, func() {
				path := func() string {
					return locales.ChainNext() + " · " + locales.ChainDevice() + " → " + preview.Get().path
				}
				ui.Text(path).Style(style.FontSize(12), style.SingleLine(true), style.TextColor(m.cAccentFg)).Tooltip(path)
			})
			ui.Show(func() bool { return preview.Get().Protected > 0 }, func() {
				ui.Text(locales.ChainConflict).Style(style.FontSize(12), style.TextColor(style.Palette.Warning))
			})
			ui.Show(func() bool { return preview.Get().Matched > 0 }, func() {
				examples := func() string {
					r := preview.Get()
					samples := slices.Clone(r.Examples)
					for i, n := range samples {
						if via := snapshot().catalog.Original[n]; via != "" {
							samples[i] = n + " (" + locales.ChainExisting() + ": " + via + ")"
						}
					}
					if len(samples) < r.Matched {
						samples = append(samples, "…")
					}
					return strings.Join(samples, "   ·   ")
				}
				ui.Text(examples).Style(style.FontSize(12), style.SingleLine(true), style.TextColor(m.cText2)).Tooltip(examples)
			})
		})
		ui.Row().Style(style.Align(style.Center), style.Gap(8)).Children(func() {
			ui.Switch(on, locales.CommonOn()).Key("on")
			ui.Spacer()
			m.button("cancel", locales.CommonCancel, nil, "ghost").OnClick(func() { open.Set(false) })
			m.button("save", locales.CommonSave, nil, "primary").Disabled(invalid).OnClick(func() {
				if invalid() {
					return
				}
				m.set("proxyChains", next())
				open.Set(false)
			})
		})
	})
}
