package app

import (
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// Edits stay local until Save. The password input is never populated from
// storage, and never follows a change of profile or credential type.
type easyTierPage struct {
	draft   config.EasyTier
	secret  *ui.Signal[string]
	version *ui.Signal[int]
	invalid *ui.Signal[int]
	busy    bool
}

func (s *easyTierPage) loadDraft(st config.EasyTier) {
	st.Profiles = slices.Clone(st.Profiles)
	st.Mode = cmp.Or(st.Mode, "off")
	st.Priority = cmp.Or(st.Priority, "ask")
	s.draft = st
	if s.active() == nil && len(st.Profiles) > 0 {
		s.draft.Active = st.Profiles[0].ID
	}
}

func (s *easyTierPage) reset(st config.EasyTier) {
	s.loadDraft(st)
	s.invalid.Set(0)
	s.secret.Set("")
	s.version.Update(incInt)
}

func (s *easyTierPage) active() *config.EasyTierProfile {
	for i := range s.draft.Profiles {
		if s.draft.Profiles[i].ID == s.draft.Active {
			return &s.draft.Profiles[i]
		}
	}
	return nil
}

func (s *easyTierPage) add() {
	id := rand.Text()
	s.draft.Profiles = append(s.draft.Profiles, config.EasyTierProfile{
		ID: id, Name: fmt.Sprintf("EasyTier %d", len(s.draft.Profiles)+1), ProxyName: "EasyTier", DHCP: true,
	})
	s.draft.Active = id
}

func (s *easyTierPage) remove() {
	d := &s.draft
	d.Profiles = slices.DeleteFunc(d.Profiles, func(p config.EasyTierProfile) bool { return p.ID == d.Active })
	d.Active = ""
	if len(d.Profiles) > 0 {
		d.Active = d.Profiles[0].ID
	} else {
		d.Mode = "off"
	}
}

func (m *mainUI) easytierView() {
	m.ensure()
	s := &m.etPage
	if !s.busy {
		s.loadDraft(ui.Untrack(m.settingsRead).EasyTier)
	}
	s.version = ui.NewSignal(0)
	s.secret = ui.NewSignal("")
	s.invalid = ui.NewSignal(0)
	secretInput := s.secret
	ui.OnCleanup(func() { secretInput.Set("") })
	c := ui.Current()
	reload := func() { s.reset(ui.Untrack(m.settingsRead).EasyTier) }
	save := func() {
		if s.busy || s.invalid.Peek() != 0 || (s.draft.Mode == "embedded" && s.active() == nil) {
			return
		}
		next, secret := s.draft, s.secret.Peek()
		next.Profiles = slices.Clone(next.Profiles)
		for i := range next.Profiles {
			if next.Profiles[i].Web {
				next.Profiles[i].NativeTUN = false
			}
			if next.Profiles[i].DHCP {
				next.Profiles[i].IPv4 = ""
			}
		}
		s.busy = true
		s.version.Update(incInt)
		m.run(locales.CommonFailed(), func() error {
			return m.a.saveEasyTier(context.Background(), next, secret)
		}, func(err error) {
			s.busy = false
			if err != nil {
				s.version.Update(incInt)
				return
			}
			s.reset(next)
			c.Toast(m.T("et.saved"))
		})
	}
	m.header("EasyTier", func() {
		ui.DynamicOn(s.version.Get, func(_ int) {
			if s.busy {
				ui.Text(m.T("et.saving"))
				return
			}
			m.button("cancel", locales.CommonCancel, nil, "").OnClick(reload)
			m.button("save", locales.CommonSave, nil, "primary").Disabled(func() bool {
				return s.invalid.Get() != 0 || (s.draft.Mode == "embedded" && s.active() == nil)
			}).OnClick(save)
		})
	})
	ui.ScrollView().Key("et").TrackScroll(m.keepScroll("et")).Style(style.Grow(1), style.Padding(4, 22, 22)).Children(func() {
		ui.Column().Style(style.Gap(12)).Children(func() {
			ui.DynamicOn(s.version.Get, func(_ int) {
				if !s.busy {
					m.etEditor()
				}
			})
		})
	})
}

func (m *mainUI) etEditor() {
	s := &m.etPage
	c := ui.Current()
	d := &s.draft
	change := func(fn func()) {
		if line := s.invalid.Peek(); line > 0 {
			c.Toast(fmt.Sprintf("%s %d", m.T("et.forwardError"), line))
			return
		}
		apply := func() {
			s.secret.Set("")
			fn()
			s.version.Update(incInt)
		}
		if s.secret.Peek() != "" {
			m.confirm("EasyTier", m.T("et.discard"), locales.CommonDelete(), apply)
		} else {
			apply()
		}
	}
	m.segmentedFill("mode", slices.Index(tsModes, d.Mode), func(i int) {
		if i >= 0 && i < len(tsModes) && d.Mode != tsModes[i] {
			change(func() { d.Mode = tsModes[i] })
		}
	}, locales.TsModeOff, locales.TsModeEmbedded, locales.TsModeSystem)
	m.etConnection()
	switch d.Mode {
	case "system":
		m.card("system", m.T("et.interface"), icAppWindow, nil, func() {
			input := ui.NewSignal(d.Interface)
			m.field("", m.T("et.system"), "", func() {
				ui.TextInput(input).Key("interface").OnChange(func() { d.Interface = strings.TrimSpace(input.Peek()) })
			})
		})
		m.etRoutingOptions()
	case "embedded":
		p := s.active()
		m.card("profile", m.T("et.profile"), icWaypoints, func() {
			m.iconButton("add", icPlus, locales.CommonAdd).OnClick(func() { change(s.add) })
			if p != nil {
				m.iconButton("remove", icTrash2, locales.CommonDelete).OnClick(func() {
					m.confirm(locales.CommonDelete(), p.Name, locales.CommonDelete(), func() {
						s.secret.Set("")
						s.invalid.Set(0)
						s.remove()
						s.version.Update(incInt)
					})
				})
			}
		}, func() {
			if p == nil {
				ui.Text(m.T("et.empty"))
				return
			}
			names := make([]string, len(d.Profiles))
			var cur string
			for i, profile := range d.Profiles {
				names[i] = fmt.Sprintf("%d · %s", i+1, profile.Name)
				if profile.ID == p.ID {
					cur = names[i]
				}
			}
			selected := ui.NewSignal(cur)
			dropdown(selected, names).OnChange(func() {
				if i := slices.Index(names, selected.Peek()); i >= 0 && d.Profiles[i].ID != p.ID {
					selected.Set(cur)
					change(func() { d.Active = d.Profiles[i].ID })
				}
			})
			m.etText(m.T("et.name"), &p.Name)
			m.etText(m.T("et.proxy"), &p.ProxyName)
			m.segmentedFill("web", slices.Index([]bool{false, true}, p.Web), func(i int) {
				if web := i == 1; web != p.Web {
					change(func() { p.Web = web })
				}
			}, m.T("et.manual"), "Web")
			label := m.T("et.web")
			if !p.Web {
				m.etText(m.T("et.network"), &p.NetworkName)
				label = m.T("et.secret")
			}
			ph := ""
			if m.a != nil && m.a.et.hasSecret(p.ID, p.Web) {
				ph = m.T("et.keep")
			}
			m.field(label, "", "", func() { ui.TextInput(s.secret).Password(true).Placeholder(ph).Key("secret") })
			if !p.Web {
				m.etList(m.T("et.peers"), &p.Peers)
				m.etText(m.T("et.hostname"), &p.Hostname)
				dhcp := m.etSwitch("DHCP", &p.DHCP)
				ui.Show(func() bool { return !dhcp.Get() }, func() { m.etText("IPv4", &p.IPv4) })
			}
		})
		if p != nil {
			m.etAdvanced(p)
		}
	default:
		m.banner("info", m.T("et.off"), nil)
	}
}

func (m *mainUI) etText(label string, dst *string) {
	v := ui.NewSignal(*dst)
	m.field(label, "", "", func() {
		ui.TextInput(v).Key(label).OnChange(func() { *dst = strings.TrimSpace(v.Peek()) })
	})
}

func (m *mainUI) etSwitch(label string, dst *bool) *ui.Signal[bool] {
	v := ui.NewSignal(*dst)
	m.setting(label, label, "", func() {
		ui.Switch(v, "").Label(label).OnChange(func() { *dst = v.Peek() })
	})
	return v
}

func (m *mainUI) etList(label string, dst *[]string) {
	v := ui.NewSignal(strings.Join(*dst, "\n"))
	ui.Column().Style(style.Gap(5), style.MinHeight(107), style.Shrink(0)).Children(func() {
		ui.Text(label).Style(style.FontSize(12.5), style.FontWeight(550), style.TextColor(m.cText2))
		ui.TextArea(v).Key(label).Style(style.Height(80), style.MinHeight(80)).OnChange(func() { *dst = strings.Fields(v.Peek()) })
	})
}

func (m *mainUI) etAdvanced(p *config.EasyTierProfile) {
	m.card("advanced", m.T("et.advanced"), icSettings2, nil, func() {
		m.etText(m.T("et.control"), &p.ControlVia)
		m.etList(m.T("et.routes"), &p.Routes)
		m.etSwitch(m.T("et.selector"), &p.JoinSelector)
		m.etText(m.T("et.zone"), &p.TLDDNSZone)
		if !p.Web {
			if runtime.GOOS == "windows" {
				on := m.etSwitch(m.T("et.nativeTun"), &p.NativeTUN)
				ui.Show(on.Get, func() { m.banner("warning", m.T("et.nativeHint"), nil) })
			}
			m.etList(m.T("et.proxyNetworks"), &p.ProxyNetworks)
			m.etList(m.T("et.exits"), &p.ExitNodes)
			m.etSwitch(m.T("et.latency"), &p.LatencyFirst)
			m.etSwitch("KCP", &p.EnableKCP)
			m.etSwitch("QUIC", &p.EnableQUIC)
		}
	})
	m.etRoutingOptions()
	m.etForwards(p)
}

func (m *mainUI) etRoutingOptions() {
	d := &m.etPage.draft
	m.card("mesh-routing", m.T("et.priority"), icWaypoints, nil, func() {
		m.etSwitch("MagicDNS", &d.MagicDNS)
		m.etSwitch(m.T("et.coexist"), &d.Coexist)
		options := []string{"ask", "easytier", "tailscale"}
		priority := ui.NewSignal(slices.Index(options, d.Priority))
		m.field(m.T("et.priority"), "", "", func() {
			m.segmentedFill("priority", priority.Get, func(i int) {
				if i >= 0 && i < len(options) {
					d.Priority = options[i]
					priority.Set(i)
				}
			}, m.T("et.ask"), "EasyTier", "Tailscale")
		})
	})
}

func (m *mainUI) etForwards(p *config.EasyTierProfile) {
	s := &m.etPage
	m.card("forward", m.T("et.forward"), icWaypoints, nil, func() {
		text := ui.NewSignal(etForwardText(p.Forwards))
		m.field("", m.T("et.forwardHint"), func() string {
			if line := s.invalid.Get(); line > 0 {
				return fmt.Sprintf("%s %d", m.T("et.forwardError"), line)
			}
			return ""
		}, func() {
			ui.TextArea(text).Key("rules").Placeholder("out tcp 8080 10.0.0.2:80\nin udp 5353 127.0.0.1:5353").Style(style.Height(96), style.Font("ui-monospace")).OnChange(func() {
				rules, line := etParseForwards(text.Peek())
				s.invalid.Set(line)
				if line == 0 {
					p.Forwards = rules
				}
			})
		})
	})
}

func etForwardText(rules []coreapi.EasyTierForward) string {
	lines := make([]string, len(rules))
	for i, rule := range rules {
		direction := "out"
		if rule.Inbound {
			direction = "in"
		}
		lines[i] = fmt.Sprintf("%s %s %d %s", direction, rule.Protocol, rule.ListenPort, rule.Target)
	}
	return strings.Join(lines, "\n")
}

// Return the first offending line, never a partially parsed rule set.
func etParseForwards(text string) ([]coreapi.EasyTierForward, int) {
	var rules []coreapi.EasyTierForward
	seen := make(map[coreapi.EasyTierForward]bool)
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(strings.ToLower(line))
		if len(f) == 0 {
			continue
		}
		if len(f) != 4 || (f[0] != "in" && f[0] != "out") || (f[1] != "tcp" && f[1] != "udp") {
			return nil, i + 1
		}
		port, err := strconv.ParseUint(f[2], 10, 16)
		if err != nil || port == 0 {
			return nil, i + 1
		}
		rule := coreapi.EasyTierForward{Inbound: f[0] == "in", Protocol: f[1], ListenPort: uint16(port)}
		target, err := netip.ParseAddrPort(f[3])
		if seen[rule] || err != nil || !target.Addr().Is4() || target.Port() == 0 ||
			(rule.Inbound && !target.Addr().IsLoopback()) || (!rule.Inbound && !target.Addr().IsGlobalUnicast()) {
			return nil, i + 1
		}
		seen[rule] = true
		rule.Target = target.String()
		rules = append(rules, rule)
	}
	return rules, 0
}

func (m *mainUI) etConnection() {
	if m.a == nil {
		return
	}
	c := ui.Current()
	st := m.a.et.status()
	version := ui.NewSignal(0)
	var stop, refresh func()
	refresh = func() {
		stop = c.After(2*time.Second, func() {
			if next := m.a.et.status(); !reflect.DeepEqual(st, next) {
				st = next
				version.Update(incInt)
			}
			refresh()
		})
	}
	refresh()
	ui.OnCleanup(func() { stop() })
	ui.DynamicOn(version.Get, func(_ int) {
		if st.Source == "off" || st.BackendState == "" {
			return
		}
		m.card("status", m.T("et.status"), icWaypoints, func() {
			tone := "warning"
			if st.BackendState == "Running" {
				tone = "success"
			}
			state := st.BackendState
			switch state {
			case "Running", "Stopped", "Starting":
				state = m.T("ts.state." + state)
			case "NoState":
				state = m.T("et.missing")
			case "Retrying":
				state = m.T("et.retrying")
			case "Connecting":
				state = m.T("et.connecting")
			case "Waiting":
				state = m.T("et.waiting")
			}
			m.badge(state, tone)
		}, func() {
			ui.Text(strings.TrimSpace(strings.Join([]string{st.Hostname, st.Interface, st.IPv4}, " "))).Style(style.FontWeight(600))
			if st.Error != "" {
				ui.Text(st.Error).Style(style.TextColor(style.Palette.Danger))
			}
			if len(st.Routes) != 0 {
				ui.Text(strings.Join(st.Routes, ", ")).Style(style.TextColor(style.Palette.TextMuted))
			}
			for _, peer := range st.Peers {
				ui.Column().Style(style.Gap(4)).Children(func() {
					via := locales.TsRelay()
					if peer.Direct {
						via = locales.TsDirect()
					}
					ui.Text(cmp.Or(peer.Hostname, fmt.Sprint(peer.ID)) + " · " + peer.IPv4).Style(style.FontWeight(550))
					ui.Textf("%s · %d ms · ↓%s ↑%s  %s", via, peer.LatencyMS, fmtBytes(int64(peer.RxBytes)), fmtBytes(int64(peer.TxBytes)), strings.Join(peer.Routes, ", ")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
				})
			}
		})
	})
}
