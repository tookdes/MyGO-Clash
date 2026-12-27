package coreapi

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type chainRoundTrip func(*http.Request) (*http.Response, error)

func (f chainRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestProviderProxyDelayUsesQualifiedMember(t *testing.T) {
	c := &Client{hc: &http.Client{Transport: chainRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.EscapedPath() != "/providers/proxies/one%2Ftwo/exit%20%231/healthcheck" || r.URL.Query().Get("timeout") != "750" || r.URL.Query().Get("url") != "https://test.invalid/" {
			t.Fatalf("wrong request: %v", r)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"delay":84}`))}, nil
	})}}
	d, err := c.ProviderProxyDelay(context.Background(), "one/two", "exit #1", "https://test.invalid/", 750*time.Millisecond)
	if err != nil || d != 84 {
		t.Fatalf("%d %v", d, err)
	}
}
