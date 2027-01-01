package coreapi

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type logTransport func(*http.Request) (*http.Response, error)

func (f logTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStreamLogsLegacyFallback(t *testing.T) {
	for _, status := range []int{200, 404, 403} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			c := &Client{stream: &http.Client{Transport: logTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				code := status
				path := PathLogs
				if calls == 2 && status == 404 {
					path, code = "/logs", 200
				}
				if r.URL.Path != path || r.URL.Query().Get("level") != "debug" {
					t.Fatal(r.URL)
				}
				body := `{"type":"debug","payload":"test"}`
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}}
			var event LogEvent
			err := c.StreamLogs(t.Context(), "debug", func(e LogEvent) { event = e })
			if status == 403 {
				var api *APIError
				if !errors.As(err, &api) || api.Status != status || calls != 1 {
					t.Fatal(err, calls)
				}
			} else if !errors.Is(err, io.ErrUnexpectedEOF) || event.Payload != "test" || event.Time.IsZero() {
				t.Fatal(err, event)
			}
		})
	}
}
