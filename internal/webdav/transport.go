package webdav

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Traffic returns the number of HTTP requests and body bytes read in each direction.
func (c *Client) Traffic() (requests, uploaded, downloaded int64) {
	return c.requests.Load(), c.uploaded.Load(), c.downloaded.Load()
}

type countedBody struct {
	io.ReadCloser
	count *atomic.Int64
}

func (b countedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.count.Add(int64(n))
	return n, err
}

// Apply the guard and counters per round trip, including redirects.
type transport struct {
	*http.Transport
	client *Client
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	c := t.client
	if limit := c.activeLimit(); limit != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, limit
	}
	if req.Body != nil && req.Body != http.NoBody {
		req = req.WithContext(req.Context())
		req.Body = countedBody{req.Body, &c.uploaded}
		if getBody := req.GetBody; getBody != nil {
			req.GetBody = func() (io.ReadCloser, error) {
				body, err := getBody()
				if err != nil {
					return nil, err
				}
				return countedBody{body, &c.uploaded}, nil
			}
		}
	}
	c.requests.Add(1)
	resp, err := t.Transport.RoundTrip(req)
	if err == nil && resp.Body != http.NoBody {
		resp.Body = countedBody{resp.Body, &c.downloaded}
	}
	return resp, err
}

// LimitError indicates the server has limited requests or exhausted a quota.
type LimitError struct {
	Status  int
	RetryAt time.Time
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("WebDAV HTTP %d: retry at %s", e.Status, e.RetryAt.Format(time.RFC3339))
}

// RetryAt returns the end of the current cooldown, or zero if not limited.
func (c *Client) RetryAt() time.Time {
	if limit := c.activeLimit(); limit != nil {
		return limit.RetryAt
	}
	return time.Time{}
}

func (c *Client) activeLimit() *LimitError {
	c.mu.Lock()
	defer c.mu.Unlock()
	limit := c.limit
	if time.Now().Before(limit.RetryAt) {
		return &limit
	}
	return nil
}

func (c *Client) recordLimit(resp *http.Response) *LimitError {
	retry := strings.TrimSpace(resp.Header.Get("Retry-After"))
	fallback := 15 * time.Minute
	switch resp.StatusCode {
	case http.StatusInsufficientStorage, 509:
		fallback = 24 * time.Hour
	case http.StatusTooManyRequests:
	case http.StatusServiceUnavailable, http.StatusForbidden:
		if retry == "" {
			return nil
		}
	default:
		return nil
	}
	now := time.Now()
	at := now.Add(fallback)
	if seconds, err := strconv.ParseUint(retry, 10, 32); err == nil && seconds > 0 {
		at = now.Add(time.Duration(seconds) * time.Second)
	} else if date, err := http.ParseTime(retry); err == nil && date.After(now) {
		at = date
	}
	// A broken server clock or overflowing quota hint must not permanently
	// silence the scheduler. Honor shorter deadlines and retry at most daily.
	if ceiling := now.Add(24 * time.Hour); at.After(ceiling) {
		at = ceiling
	}
	limit := LimitError{Status: resp.StatusCode, RetryAt: at}
	c.mu.Lock()
	defer c.mu.Unlock()
	// A later response to an already in-flight request must not shorten a cooldown.
	if at.After(c.limit.RetryAt) {
		c.limit = limit
	} else {
		limit.RetryAt = c.limit.RetryAt
	}
	return &limit
}
