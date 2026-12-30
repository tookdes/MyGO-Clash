package app

import (
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
)

func offlineRules(t *testing.T, profile string) *mainUI {
	a := newDashTestApp(t)
	m := &mainUI{a: a, page: "rules", st: a.settings.Get()}
	m.state.ProfileUID, m.state.ProfileName = profile, "Offline"
	m.state.Core.Status = coremgr.StatusRunning
	// Satisfy the runtime watcher without ever asking a core for data.
	m.rules.loaded = homeKey{runtime: 1, ready: true}
	m.rules.has = true
	return m
}

func clickRuleControl(t *testing.T, tt *ui.Tester, label string) {
	t.Helper()
	if err := tt.Click(label); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	tt.Advance(time.Second)
}

func TestRulesEditorButtons(t *testing.T) {
	for _, tc := range []struct{ button, owner, title string }{
		{locales.RulesQuickRules(), "Rules", locales.RulesQuickRules()},
		{locales.RulesEdit(), "p", locales.ProfilesExtRules() + " · Offline"},
	} {
		t.Run(tc.owner, func(t *testing.T) {
			m := offlineRules(t, "p")
			// The tester has no native Window.Update. Supply its completed
			// extension load but use the real buttons, overlays and rule form.
			tt := dialogTester(m, func() {
				m.rulesViewWithEditor(func(owner, prof, title, kind string, draft *[2]string) {
					if owner != tc.owner || prof != "p" || title != tc.title || kind != "rules" || draft != nil {
						t.Fatalf("wrong editor: %q %q %q %q %v", owner, prof, title, kind, draft)
					}
					s := &m.profs
					s.seqUID = owner
					s.seqKind, s.seqName, s.seqPatch = kind, title, &enhance.SeqPatch{}
					s.seqNames.Builtin = []string{"DIRECT"}
					s.seq.Set(true)
				})
			})
			defer tt.Close()
			clickRuleControl(t, tt, tc.button)
			scope := locales.RulesEditTip()
			if tc.owner == "Rules" {
				scope = locales.RulesQuickTip()
			}
			for _, label := range []string{tc.title, scope, locales.CommonSave(), locales.EditorEditYaml(), locales.EditorRuleOrder()} {
				if r, ok := tt.Find(label); !ok || r.W <= 0 || r.H <= 0 || r.Y+r.H > 800 {
					t.Fatalf("missing editor content %q: %v", label, r)
				}
			}
			m.profs.rulePayload.Set("example.org")
			tt.Frame()
			clickRuleControl(t, tt, locales.CommonAdd())
			if _, ok := tt.Find("DOMAIN-SUFFIX,example.org,DIRECT"); !ok {
				t.Fatalf("rule was not added: %v", tt.Texts())
			}
		})
	}
	m := offlineRules(t, "")
	tt := dialogTester(m, m.rulesView)
	defer tt.Close()
	for _, label := range []string{locales.RulesQuickRules(), locales.RulesEdit()} {
		if _, ok := tt.Find(label); ok {
			t.Errorf("%q requires a profile for targets", label)
		}
	}
}

func TestRulesGroupNavigation(t *testing.T) {
	const group = "🇬🇧 London"
	for _, prev := range []string{"chains", "sequences"} {
		t.Run(prev, func(t *testing.T) {
			m := offlineRules(t, "p")
			m.nav.ensure()
			m.nav.sub["proxies"] = prev
			m.rules.groups = map[string]bool{group: true}
			m.rules.view.Rules = []coreapi.Rule{{Type: "RuleSet", Payload: "video", Proxy: group}}
			tt := dialogTester(m, m.rulesView)
			defer tt.Close()
			if prev == "chains" {
				clickRuleControl(t, tt, "London")
			} else {
				clickRuleControl(t, tt, locales.RulesActions())
				clickRuleControl(t, tt, locales.RulesGoGroup())
			}
			if m.page != "proxies" || m.nav.sub["proxies"] != "groups" || m.proxies.focus != group {
				t.Fatalf("landed on %s/%s, focus %q", m.page, m.nav.sub["proxies"], m.proxies.focus)
			}
		})
	}
}

func TestRulesReloadRebindsRowsAndResetsTemporarySwitches(t *testing.T) {
	m := offlineRules(t, "p")
	view := func(domain string, disabled bool) RulesView {
		return RulesView{revision: coreapi.RuleRevision{ConfigHash: domain, AppliedAt: time.Now()}, Rules: []coreapi.Rule{
			{Index: 0, Type: "Domain", Payload: domain, Proxy: "DIRECT", Extra: &coreapi.RuleExtra{Disabled: disabled}},
		}}
	}
	m.rules.view = view("old.example", true)
	tt := dialogTester(m, m.rulesView)
	defer tt.Close()
	if _, ok := tt.Find("old.example"); !ok {
		t.Fatal(tt.Texts())
	}
	if _, ok := tt.Find(locales.RulesEnableAll()); !ok {
		t.Fatal("missing temporary switch banner")
	}
	next := view("new.example", false)
	reloaded := view("old.example", false)
	reloaded.revision.AppliedAt = m.rules.view.revision.AppliedAt.Add(time.Second)
	if rulesRestored(m.rules.view, m.rules.view) != 0 || rulesRestored(m.rules.view, next) != 0 || rulesRestored(m.rules.view, reloaded) != 1 {
		t.Fatal("reload notice must only count previously disabled rules")
	}
	m.rules.view = next
	m.rules.viewSig.Set(m.rules.view)
	tt.Frame()
	tt.Advance(time.Second)
	if _, ok := tt.Find("new.example"); !ok {
		t.Fatal(tt.Texts())
	}
	if _, ok := tt.Find("old.example"); ok {
		t.Fatal("kept a stale row for the same index")
	}
	if _, ok := tt.Find(locales.RulesEnableAll()); ok {
		t.Fatal("temporary switch survived a reload")
	}
}

func TestRuleTargetFlags(t *testing.T) {
	m := offlineRules(t, "p")
	m.rules.view.Rules = []coreapi.Rule{
		{Index: 0, Type: "Domain", Payload: "example.org", Proxy: "🇬🇧 London"},
		{Index: 1, Type: "RuleSet", Payload: "video", Proxy: "🇯🇵 Tokyo"},
		{Index: 2, Type: "Match", Proxy: "100 GB"},
		{Index: 3, Type: "Domain", Payload: "unknown.example", Proxy: "🇿🇿 Unknown"},
		{Index: 4, Type: "Domain", Payload: "plain.example", Proxy: "GB"},
	}
	tt := dialogTester(m, m.rulesView)
	defer tt.Close()
	for _, plain := range []string{"GB", "🇿🇿 Unknown"} {
		if _, ok := tt.Find(plain); !ok {
			t.Errorf("lost literal target %q", plain)
		}
	}
	img := tt.Image()
	for _, label := range []string{"London", "Tokyo", "100 GB"} {
		r, ok := tt.Find(label)
		if !ok {
			t.Fatalf("missing %q: %v", label, tt.Texts())
		}
		// Check the rendered SVG beside the label, not just the parsed code.
		var red, blue bool
		for y := int(r.Center().Y) - 8; y < int(r.Center().Y)+8; y++ {
			for x := int(r.X) - 28; x < int(r.X)-5; x++ {
				c := img.RGBAAt(x, y)
				red = red || c.R > 150 && c.G < 80 && c.B < 100
				blue = blue || c.R < 60 && c.G < 90 && c.B > 90
			}
		}
		if red != (label != "100 GB") || blue != (label == "London") {
			t.Errorf("%s: red=%v blue=%v", label, red, blue)
		}
	}
	m.rules.search.Set("🇬🇧")
	tt.Frame()
	tt.Advance(time.Second)
	if _, ok := tt.Find("London"); !ok {
		t.Fatal("search lost the original flag")
	}
	if _, ok := tt.Find("Tokyo"); ok {
		t.Fatal("search did not filter other flags")
	}
	if got := ruleLine(&m.rules.view.Rules[0]); got != "DOMAIN,example.org,🇬🇧 London" {
		t.Fatalf("copy changed target: %q", got)
	}
}
