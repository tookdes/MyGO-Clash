package profiles

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSubscriptionProxyConstraint(t *testing.T) {
	m := newManager(t)
	var direct, proxied atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		direct.Add(1)
		if r.URL.Path == "/blocked" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, sub)
	}))
	defer origin.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() || r.Host != origin.Listener.Addr().String() {
			t.Errorf("not a proxy request: %s", r.URL)
		}
		proxied.Add(1)
		fmt.Fprint(w, sub)
	}))
	defer proxy.Close()
	ctx := t.Context()
	np := NewProfile{Type: TypeRemote, URL: origin.URL, Option: Option{WithProxy: true}}
	if _, err := m.Create(ctx, np); !errors.Is(err, ErrProxyUnavailable) || direct.Load() != 0 {
		t.Fatalf("proxy-only create: %v, direct=%d", err, direct.Load())
	}
	addr := proxy.Listener.Addr().String()
	m.ProxyAddr = func() string { return addr }
	p, err := m.Create(ctx, np)
	if err != nil || proxied.Load() != 1 || direct.Load() != 0 {
		t.Fatalf("proxied create: %v, proxied=%d direct=%d", err, proxied.Load(), direct.Load())
	}
	addr = ""
	on, off := true, false
	for _, override := range []*bool{nil, &on} {
		if _, err := m.Update(ctx, p.UID, override); !errors.Is(err, ErrProxyUnavailable) || direct.Load() != 0 {
			t.Fatalf("proxy-only update: %v, direct=%d", err, direct.Load())
		}
	}
	if _, err := m.Update(ctx, p.UID, &off); err != nil || direct.Load() != 1 {
		t.Fatalf("forced direct: %v, direct=%d", err, direct.Load())
	}
	// A failure on the selected transport never authorizes another one.
	lookups := 0
	m.ProxyAddr = func() string {
		lookups++
		return proxy.Listener.Addr().String()
	}
	blocked := NewProfile{Type: TypeRemote, URL: origin.URL + "/blocked"}
	if _, err := m.Create(ctx, blocked); err == nil || lookups != 0 || proxied.Load() != 1 || direct.Load() != 2 {
		t.Fatalf("unauthorized fallback: %v, lookups=%d proxied=%d direct=%d", err, lookups, proxied.Load(), direct.Load())
	}
	blocked.Option.WithProxy = true
	if _, err := m.Create(ctx, blocked); err != nil || lookups != 1 || proxied.Load() != 2 || direct.Load() != 2 {
		t.Fatalf("explicit retry: %v, lookups=%d proxied=%d direct=%d", err, lookups, proxied.Load(), direct.Load())
	}
}
