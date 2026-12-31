package webdav

import (
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestDAVCloseIdleConnections(t *testing.T) {
	peers := make(chan string, 2)
	c := localClient(t, func(w http.ResponseWriter, r *http.Request) {
		peers <- r.RemoteAddr
		io.WriteString(w, "ok")
	})
	for range 2 {
		if _, _, err := c.Get(t.Context(), "item"); err != nil {
			t.Fatal(err)
		}
		c.CloseIdleConnections()
	}
	if <-peers == <-peers {
		t.Fatal("connection was reused after close")
	}
}

func TestDAVWeakGuardAndRFC3339(t *testing.T) {
	var requests atomic.Int32
	c := localClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "PROPFIND" {
			t.Error(r.Method)
		}
		w.WriteHeader(207)
		io.WriteString(w, `<multistatus xmlns="DAV:"><response><href>/objects/a.bin</href><propstat><prop><getlastmodified>2026-02-03T04:05:06.123+08:00</getlastmodified><getetag>W/"weak"</getetag></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>`)
	})
	defer c.CloseIdleConnections()
	infos, err := c.List(t.Context(), "objects")
	if err != nil || len(infos) != 1 || infos[0].ModTime.UTC().Format(time.RFC3339Nano) != "2026-02-02T20:05:06.123Z" {
		t.Fatal(infos, err)
	}
	tag := infos[0].ETag
	if _, err := c.Put(t.Context(), "x", nil, Condition{IfMatch: tag}); !errors.Is(err, ErrPrecondition) {
		t.Fatal(err)
	}
	if err := c.Delete(t.Context(), "x", tag); !errors.Is(err, ErrPrecondition) || requests.Load() != 1 {
		t.Fatal(err, requests.Load())
	}
}
