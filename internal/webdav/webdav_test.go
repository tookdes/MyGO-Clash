package webdav

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func localClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	c, err := New(s.URL, "", "", Options{AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGetIfChanged(t *testing.T) {
	const tag = `W/"v1"`
	c := localClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first" {
			if r.Header.Values("If-None-Match") != nil {
				t.Error("unexpected condition")
			}
			w.Header().Set("ETag", tag)
		} else if r.Header.Get("If-None-Match") != tag {
			t.Error("missing condition")
		}
		if r.URL.Path == "/same" {
			w.WriteHeader(304)
			return
		}
		io.WriteString(w, "body")
	})
	ctx := t.Context()
	data, etag, err := c.Get(ctx, "first")
	if err != nil || string(data) != "body" || etag != tag {
		t.Fatal(data, etag, err)
	}
	data, etag, same, err := c.GetIfChanged(ctx, "same", tag)
	if err != nil || !same || data != nil || etag != tag {
		t.Fatal(data, etag, same, err)
	}
	data, etag, same, err = c.GetIfChanged(ctx, "no-tag", tag)
	if err != nil || same || string(data) != "body" || etag != "" {
		t.Fatal(data, etag, same, err)
	}
	if n, up, down := c.Traffic(); n != 3 || up != 0 || down != 8 {
		t.Fatal(n, up, down)
	}
}

func TestTraffic(t *testing.T) {
	c := localClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		switch {
		case r.URL.Path == "/redirect" && r.URL.RawQuery == "":
			w.Header().Set("Location", "/redirect?done")
			w.WriteHeader(307)
		case r.URL.Path == "/redirect":
			io.WriteString(w, "unread")
		default:
			w.WriteHeader(500)
			io.WriteString(w, strings.Repeat("x", 1024))
		}
	})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := c.Put(t.Context(), "redirect", []byte("abc"), Condition{}); err != nil {
				t.Error(err)
			}
			c.Traffic()
			if _, _, err := c.Get(t.Context(), "error"); err == nil {
				t.Error("expected HTTP error")
			}
		})
	}
	wg.Wait()
	if n, up, down := c.Traffic(); n != 24 || up != 48 || down != 8*512 {
		t.Fatal(n, up, down)
	}
}

func TestCooldown(t *testing.T) {
	date := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	for _, tc := range []struct {
		status int
		retry  string
		delay  time.Duration
	}{
		{429, "", 15 * time.Minute},
		{429, "invalid", 15 * time.Minute},
		{429, "4294967295", 24 * time.Hour},
		{503, time.Now().UTC().AddDate(10, 0, 0).Format(http.TimeFormat), 24 * time.Hour},
		{507, "", 24 * time.Hour},
		{509, "", 24 * time.Hour},
		{403, "120", 120 * time.Second},
		{503, date.Format(http.TimeFormat), 0},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			var hits atomic.Int64
			c := localClient(t, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if tc.retry != "" {
					w.Header().Set("Retry-After", tc.retry)
				}
				w.WriteHeader(tc.status)
			})
			start := time.Now()
			_, _, err := c.Get(t.Context(), "file")
			at := c.RetryAt()
			if tc.delay == 0 && !at.Equal(date) || tc.delay > 0 && (at.Before(start.Add(tc.delay)) || at.After(time.Now().Add(tc.delay))) {
				t.Fatalf("unexpected retry time %v", at)
			}
			for _, err := range []error{err, c.Delete(t.Context(), "old", ""), c.MkdirAll(t.Context(), "a/b")} {
				var limit *LimitError
				if !errors.As(err, &limit) || limit.Status != tc.status || !limit.RetryAt.Equal(at) {
					t.Fatal(err)
				}
			}
			if n, up, down := c.Traffic(); n != 1 || up != 0 || down != 0 || hits.Load() != 1 {
				t.Fatal(n, up, down, hits.Load())
			}
		})
	}
}

func TestNoCooldown(t *testing.T) {
	c := localClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth" {
			w.WriteHeader(403)
		} else {
			w.WriteHeader(503)
		}
	})
	c.limit = LimitError{Status: 429, RetryAt: time.Now().Add(-time.Minute)}
	if err := c.Delete(t.Context(), "auth", ""); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
	var limit *LimitError
	if err := c.Delete(t.Context(), "busy", ""); err == nil || errors.As(err, &limit) || !c.RetryAt().IsZero() {
		t.Fatal(err, c.RetryAt())
	}
}
