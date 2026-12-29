package tools

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type speedTransport func(*http.Request) (*http.Response, error)

func (f speedTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestSpeedFailedStreamsFinishEarly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var latency, down, up atomic.Int32
		client := &http.Client{Transport: speedTransport(func(req *http.Request) (*http.Response, error) {
			r := &http.Response{StatusCode: 200, Body: http.NoBody}
			switch {
			case req.Method == http.MethodPost:
				up.Add(1)
				req.Body.Close()
				r.StatusCode = 429
			case req.URL.Query().Get("bytes") == "0":
				latency.Add(1)
			case down.Add(1) == 1:
				r.StatusCode = 503
			default:
				// The remaining downloads work throughout their timed phase.
				r.Body = io.NopCloser(speedBody{req.Context()})
			}
			return r, nil
		})}
		start := time.Now()
		var last SpeedSample
		result := speedWithClient(t.Context(), client, func(s SpeedSample) { last = s })
		if latency.Load() != 8 || down.Load() != speedStreams || up.Load() != speedStreams || time.Since(start) != speedPhase {
			t.Fatalf("unexpected requests/time: latency=%d down=%d up=%d elapsed=%s", latency.Load(), down.Load(), up.Load(), time.Since(start))
		}
		if last != result || result.Phase != "done" || result.Download <= 0 || result.Upload != 0 || result.Bytes <= 0 || result.Error != "HTTP 503" {
			t.Fatalf("lost valid samples or first failure: %+v", result)
		}
	})
}

type speedBody struct{ ctx context.Context }

func (r speedBody) Read(buf []byte) (int, error) {
	select {
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	case <-time.After(50 * time.Millisecond):
		return len(buf), nil
	}
}

func TestSpeedUploadRejectionIsNotSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &http.Client{Transport: speedTransport(func(req *http.Request) (*http.Response, error) {
			r := &http.Response{StatusCode: 200, Body: http.NoBody}
			if req.Method == http.MethodPost {
				req.Body.Close()
				r.StatusCode = 403
			} else if req.URL.Query().Get("bytes") != "0" {
				r.Body = io.NopCloser(speedBody{req.Context()})
			}
			return r, nil
		})}
		start := time.Now()
		result := speedWithClient(t.Context(), client, func(SpeedSample) {})
		if time.Since(start) != speedPhase || result.Download <= 0 || result.Error != "HTTP 403" {
			t.Fatalf("unexpected speed result: %+v", result)
		}
	})
}
