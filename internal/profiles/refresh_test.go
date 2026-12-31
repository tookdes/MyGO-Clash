package profiles

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRefreshProtectsStoredSubscription(t *testing.T) {
	var body atomic.Value
	body.Store(sub)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body.Load())
	}))
	defer s.Close()
	m := newManager(t)
	p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: s.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		"proxies: []\nrules: ['MATCH,DIRECT']", "proxies: [{name: only, type: direct}]", "proxy-providers: {}",
		"proxy-providers: {x: {type: inline, payload: []}}", "proxy-providers: {x: {type: http}}",
		"proxies: [{name: node, type: socks5, server: localhost, port: 65536}]", "proxies: [garbage]", "proxies: {}", "rules: [oops]",
		strings.Replace(sub, "MATCH,Proxy", "{}", 1), strings.Replace(sub, "[HK, DIRECT]", "invalid", 1),
	} {
		body.Store(invalid)
		if _, err := m.Update(t.Context(), p.UID, nil); err == nil {
			t.Errorf("accepted %q", invalid)
		}
		got, _ := m.Content(p.UID)
		q, _ := m.Get(p.UID)
		if string(got) != sub || q.Prev != nil || q.LastError == "" {
			t.Fatalf("bad update changed stored content: %+v", q)
		}
	}
	for _, valid := range []string{
		"proxy-providers: {x: {type: http, url: 'https://example.invalid/nodes'}}",
		"proxy-providers: {x: {type: file, path: ./nodes.yaml}}",
		"proxy-providers: {x: {type: inline, payload: [{name: node, type: socks5, server: host, port: '443'}]}}",
		"ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388#Tokyo\nunknown://skipped", sub,
	} {
		body.Store(valid)
		if _, err := m.Update(t.Context(), p.UID, nil); err != nil {
			t.Fatalf("%q: %v", valid, err)
		}
	}
	q, err := m.Rollback(p.UID)
	if err != nil || !q.Converted || q.Skipped != 1 || q.Prev.Converted {
		t.Fatalf("conversion metadata lost: %+v %v", q, err)
	}
}

func TestRefreshInvalidatedByPublishedChange(t *testing.T) {
	for _, action := range []string{"edit", "rollback", "patch-failure", "sync"} {
		t.Run(action, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			var request atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := request.Add(1)
				if n == 3 {
					close(started)
					<-release
					if action == "patch-failure" {
						w.WriteHeader(503)
						return
					}
				}
				fmt.Fprintf(w, "%s# %d\n", sub, n)
			}))
			defer s.Close()
			m := newManager(t)
			p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: s.URL})
			if err != nil {
				t.Fatal(err)
			}
			p, err = m.Update(t.Context(), p.UID, nil)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, e := m.Update(t.Context(), p.UID, nil); done <- e }()
			<-started
			switch action {
			case "edit":
				err = m.SetContent(p.UID, []byte(sub+"# local"))
			case "rollback":
				_, err = m.Rollback(p.UID)
			case "patch-failure":
				name := "new"
				_, err = m.Patch(p.UID, Patch{Name: &name})
			case "sync":
				err = m.UpsertItem(&p, p.UID, []byte(sub+"# synced"))
			}
			want, _ := m.Content(p.UID)
			close(release)
			late := <-done
			got, _ := m.Content(p.UID)
			q, _ := m.Get(p.UID)
			if err != nil || late == nil || string(want) != string(got) || q.LastError != "" || m.index.Retries[p.UID].Step != 0 {
				t.Fatalf("change=%v late=%v profile=%+v", err, late, q)
			}
		})
	}
}

func TestRefreshNetworkBoundaries(t *testing.T) {
	var cross atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cross.Add(1) }))
	defer other.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad":
			http.Redirect(w, r, other.URL+"/secret", 302)
		case "/ok":
			http.Redirect(w, r, "/sub", 302)
		case "/blocked":
			w.WriteHeader(403)
		default:
			if r.Referer() != "" {
				t.Error("leaked referrer")
			}
			w.Header().Set("Profile-Web-Page-Url", "javascript:secret")
			w.Header().Set("Profile-Update-Interval", "+Inf")
			fmt.Fprint(w, sub)
		}
	}))
	defer s.Close()
	m := newManager(t)
	m.ProxyAddr = func() string { t.Error("unexpected fallback"); return "" }
	for _, path := range []string{"/bad", "/blocked"} {
		_, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: s.URL + path + "?token=secret"})
		if err == nil || strings.Contains(err.Error(), "secret") || cross.Load() != 0 {
			t.Fatalf("redirect or error leaked: %v", err)
		}
	}
	p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: s.URL + "/ok?token=secret", Option: Option{TimeoutSeconds: math.MaxInt, UpdateInterval: math.MaxInt}})
	if err != nil || p.Home != "" || p.Suggested != 0 || p.Interval() != maxInterval {
		t.Fatalf("%+v %v", p, err)
	}
	if parseUserinfo("upload=9223372036854775807; download=1") != nil {
		t.Fatal("accepted overflowing usage")
	}
}

func TestRefreshDeviceLocalHistory(t *testing.T) {
	m := newManager(t)
	p := Profile{UID: "node", Type: TypeRemote, Home: "file:///secret", Prev: &Version{Size: 99}}
	if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
		t.Fatal(err)
	}
	q, _ := m.Get(p.UID)
	if q.Home != "" || q.Prev != nil {
		t.Fatal("untrusted metadata retained")
	}
	for _, uid := range []string{"NUL", "com1", "LPT²", "Node", "a?b", "x ", "x\n"} {
		if m.ValidateSync(nil, []string{uid}) == nil {
			t.Errorf("allowed tombstone %q", uid)
		}
	}
	if m.ValidateSync([]Profile{p}, []string{p.UID}) == nil {
		t.Fatal("conflicting write and deletion")
	}
	b, err := m.Export()
	if err != nil {
		t.Fatal(err)
	}
	b.Index.Items[m.find(p.UID)] = p
	if err := m.Import(b); err != nil {
		t.Fatal(err)
	}
	q, _ = m.Get(p.UID)
	if q.Home != "" || q.Prev != nil {
		t.Fatal("import retained unavailable history")
	}
}
