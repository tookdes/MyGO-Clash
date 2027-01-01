package app

import (
	"net/url"
	"strings"
	"unicode"

	"github.com/egoist/mygo"
	"github.com/mygo-clash/mygo-clash/internal/app/locales"
)

func deepLinkSubscription(raw string) *url.URL {
	if len(raw) > 16<<10 || !isDeepLink(raw) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" {
		return nil
	}
	if !(u.Host == "install-config" && (u.Path == "" || u.Path == "/")) && !(u.Host == "" && u.Path == "/install-config") {
		return nil
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["url"]) != 1 {
		return nil
	}
	s := q.Get("url")
	if strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return nil
	}
	sub, err := url.Parse(s)
	if err != nil || (sub.Scheme != "http" && sub.Scheme != "https") || sub.Hostname() == "" || sub.User != nil {
		return nil
	}
	return sub
}

// Only the regular dialog's Import button can submit the URL. Never replace
// a dialog under the pointer or use a sender-supplied name as the identity.
func (a *App) reviewSubscription(sub *url.URL) {
	mygo.RunOnMain(func() {
		a.mu.Lock()
		a.pendingURL = nil
		quitting := a.quitting
		a.mu.Unlock()
		if quitting {
			return
		}
		a.openMain("")
		m := a.main.Load()
		w := m.window()
		if w == nil || w.IsDestroyed() {
			return
		}
		w.Update(func() {
			if a.main.Load() != m {
				return
			}
			m.ensure()
			m.connPage.ensure()
			if m.connPage.asking.Peek() || m.profs.dialog.Peek() || m.profs.dlgBusy.Peek() || m.profs.importing.Peek() || m.profs.qrBusy.Peek() {
				return
			}
			m.goTo("profiles", "")
			open := func() {
				m.openProfileDialog(nil)
				m.profs.dlgURL.Set(sub.String())
			}
			// Create makes the very first profile current. Ask explicitly
			// before even offering that import, without changing normal imports.
			if _, current := a.profiles.Current(); !current {
				action := locales.ProfilesImport() + " + " + locales.ProfilesUse()
				m.confirm(action, sub.Scheme+"://"+sub.Host, action, open)
				return
			}
			open()
		})
	})
}
