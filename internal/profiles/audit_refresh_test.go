package profiles

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestRefreshMihomoNamesAndPorts(t *testing.T) {
	for _, tt := range []struct {
		node, group string
		valid       bool
	}{
		{"name: 123, type: socks5, port: 443", "name: group, type: select, proxies: [123]", true},
		{"name: 123, type: hysteria2, password: pass, port: 0, ports: '443,500-505'", "name: group, type: select, proxies: ['123']", true},
		{"name: hello, type: hysteria2, port: '', ports: '443-446'", "", false},
		{"name: hello, type: hysteria2, port: 0, ports: 'bad'", "", false},
		{"name: hello, type: hysteria2, port: 0, ports: '65536'", "", false},
		{"name: hello, type: hysteria2, port: 0", "", false},
		{"name: hello, type: socks5, port: 0, ports: '443'", "", false},
		{"name: hello, type: Shadowsocks, port: 443", "", false},
		{"name: 123, type: socks5, port: 443", "name: 1234, type: select, proxies: ['123']", false},
		{"name: 123, type: socks5, port: 443", "name: '123', type: select, proxies: [DIRECT]", false},
		{"name: hello, type: socks5, port: 443", "name: group, type: selector, proxies: [hello]", false},
		{"name: hello, type: socks5, port: 443", "name: group, type: Select, proxies: [hello]", false},
	} {
		raw := "proxies: [{server: host, " + tt.node + "}]"
		if tt.group != "" {
			raw += "\nproxy-groups: [{" + tt.group + "}]"
		}
		cfg, err := yamlx.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := validateRefresh(cfg); (err == nil) != tt.valid {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestSchedulerWaitsOnlyForForcedProxy(t *testing.T) {
	m := newManager(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.IsAbs() != (r.URL.Path == "/forced") {
			t.Errorf("wrong transport for %s", r.URL.Path)
		}
		fmt.Fprint(w, sub)
	}))
	defer s.Close()
	for _, id := range []string{"forced", "direct"} {
		p := Profile{UID: id, Type: TypeRemote, URL: s.URL + "/" + id, Option: Option{WithProxy: id == "forced"}}
		if err := m.UpsertItem(&p, id, []byte(sub)); err != nil {
			t.Fatal(err)
		}
	}
	var reports []string
	report := func(uid string, err error) {
		if err != nil {
			t.Error(err)
		}
		reports = append(reports, uid)
	}
	for range 2 {
		delay := m.updateDue(t.Context(), report)
		p, _ := m.Get("forced")
		if delay <= 0 || delay > 10*time.Second || !slices.Equal(reports, []string{"direct"}) || p.LastError != "" || m.index.Retries[p.UID].Step != 0 {
			t.Fatalf("delay=%s reports=%v failure=%q", delay, reports, p.LastError)
		}
	}
	m.ProxyAddr = func() string { return s.Listener.Addr().String() }
	if delay := m.updateDue(t.Context(), report); delay != time.Minute || !slices.Equal(reports, []string{"direct", "forced"}) {
		t.Fatalf("delay=%s reports=%v", delay, reports)
	}
}
