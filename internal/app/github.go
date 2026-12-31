package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// githubMirror serves GitHub's downloads where GitHub is out of reach, as
// Clash Verge uses it. What comes through it is signed, so it can't change
// an update, only hold one back.
const githubMirror = "https://gh-proxy.org/"

// githubTransport carries the app's own requests to GitHub, the update
// checks and downloads of mygo's updater: through the core when it runs,
// which may be the only way out, then directly, then for downloads through
// a mirror. Go's default would go directly only, ignoring the system proxy.
type githubTransport struct {
	a      *App
	core   http.RoundTripper
	direct http.RoundTripper
}

type githubEndpoint struct{}

func githubProxy(req *http.Request) (*url.URL, error) {
	addr, _ := req.Context().Value(githubEndpoint{}).(string)
	if addr == "" {
		return nil, errors.New("missing local GitHub proxy endpoint")
	}
	return &url.URL{Scheme: "http", Host: addr}, nil
}

func newGitHubTransport(a *App) *githubTransport {
	return &githubTransport{
		a:      a,
		core:   quickTransport(githubProxy),
		direct: quickTransport(nil),
	}
}

// quickTransport gives up on a route that does not answer soon, leaving
// the time to the next.
func quickTransport(proxy func(*http.Request) (*url.URL, error)) *http.Transport {
	return &http.Transport{
		Proxy:                 proxy,
		DialContext:           (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
}

func isGitHub(host string) bool {
	return host == "github.com" || host == "api.github.com" || strings.HasSuffix(host, ".githubusercontent.com")
}

func (t *githubTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !isGitHub(req.URL.Hostname()) || (req.Method != http.MethodGet && req.Method != http.MethodHead) {
		return http.DefaultTransport.RoundTrip(req)
	}
	return t.roundTrip(req, t.a.mixedAddr())
}

func (t *githubTransport) roundTrip(req *http.Request, addr string) (*http.Response, error) {
	// Bind this attempt to the verified endpoint at request creation. Never
	// ask the app for a different address in the later Proxy callback.
	public := req.URL.User == nil && req.Header.Get("Authorization") == "" && req.Header.Get("Cookie") == "" && req.Header.Get("Proxy-Authorization") == ""
	type route struct {
		name string
		rt   http.RoundTripper
		req  *http.Request
	}
	var routes []route
	if addr != "" {
		via := req.WithContext(context.WithValue(req.Context(), githubEndpoint{}, addr))
		routes = append(routes, route{"core", t.core, via})
	}
	routes = append(routes, route{"direct", t.direct, req})
	// The mirror fetches downloads, not the API.
	if public && req.URL.RawQuery == "" && req.URL.Hostname() != "api.github.com" {
		if u, err := url.Parse(githubMirror + req.URL.String()); err == nil {
			r := req.Clone(req.Context())
			r.URL, r.Host = u, ""
			routes = append(routes, route{"mirror", t.direct, r})
		}
	}
	var errs []error
	for _, r := range routes {
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		resp, err := r.rt.RoundTrip(r.req)
		if err == nil && resp.StatusCode < 500 {
			rateLimited := resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusForbidden && (resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != ""))
			if !public || !rateLimited || r.name != "core" || req.URL.Hostname() != "api.github.com" {
				return resp, nil
			}
		}
		if err == nil {
			resp.Body.Close()
			err = fmt.Errorf("HTTP %s", resp.Status)
		}
		errs = append(errs, fmt.Errorf("%s: %w", r.name, err))
	}
	return nil, errors.Join(errs...)
}
