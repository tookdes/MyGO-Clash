package app

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type githubRouteFunc func(*http.Request) (*http.Response, error)

func (f githubRouteFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGitHubPublicRateLimitRetry(t *testing.T) {
	for _, tc := range []struct {
		code                       int
		limited, auth, shouldRetry bool
	}{
		{429, false, false, true}, {403, true, false, true}, {403, false, false, false}, {403, true, true, false}, {429, true, true, false}, {404, false, false, false},
	} {
		resp := func(status int) *http.Response {
			return &http.Response{Header: make(http.Header), StatusCode: status, Body: io.NopCloser(strings.NewReader(""))}
		}
		var direct int
		tr := &githubTransport{core: githubRouteFunc(func(r *http.Request) (*http.Response, error) {
			p, err := githubProxy(r)
			if err != nil || p.Host != "127.0.0.1:7897" {
				t.Fatal("attempt lost endpoint", err)
			}
			x := resp(tc.code)
			if tc.limited {
				x.Header.Set("X-RateLimit-Remaining", "0")
			}
			return x, nil
		}), direct: githubRouteFunc(func(r *http.Request) (*http.Response, error) { direct++; return resp(200), nil })}
		r, err := http.NewRequest("GET", "https://api.github.com/repos/example/repo/releases", nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.auth {
			r.Header.Set("Authorization", "Bearer test")
		}
		got, err := tr.roundTrip(r, "127.0.0.1:7897")
		if err != nil {
			t.Fatal(err)
		}
		got.Body.Close()
		if (got.StatusCode == 200) != tc.shouldRetry || (direct == 1) != tc.shouldRetry {
			t.Fatalf("%+v: code=%d direct=%d", tc, got.StatusCode, direct)
		}
	}
}
