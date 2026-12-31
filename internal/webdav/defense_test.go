package webdav

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
)

func TestRedirectStaysOnResource(t *testing.T) {
	for _, location := range []string{"/outside", "/dav/other", "/dav%2Fitem", "/dav/../item"} {
		c := localClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusTemporaryRedirect)
		})
		if err := c.Delete(t.Context(), "dav/item", ""); err == nil {
			t.Errorf("followed %q", location)
		}
		if n, _, _ := c.Traffic(); n != 1 {
			t.Errorf("sent %d requests", n)
		}
	}
}

func TestLimitedResponses(t *testing.T) {
	c := localClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/chunked":
			w.(http.Flusher).Flush()
		case "/list/":
			w.Header().Set("Content-Length", "33554433")
		case "/exact":
			io.WriteString(w, "123")
			return
		}
		io.WriteString(w, "1234")
	})
	for _, p := range []string{"chunked", "declared"} {
		if data, _, err := c.GetLimited(t.Context(), p, 3); !errors.Is(err, ErrTooLarge) || data != nil {
			t.Error(p, data, err)
		}
	}
	if data, _, err := c.GetLimited(t.Context(), "exact", 3); err != nil || string(data) != "123" {
		t.Error(data, err)
	}
	if _, err := c.List(t.Context(), "list"); !errors.Is(err, ErrTooLarge) {
		t.Error(err)
	}
}

func TestListIgnoresForeignTimestamps(t *testing.T) {
	c := localClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<multistatus>")
		for _, href := range []string{"/other/item", "/dir/sub/item", "/dir/sub%2Fitem", "/dir/../item"} {
			fmt.Fprintf(w, `<response><href>%s</href><propstat><prop><getlastmodified>Sun, 06 Nov 1994 08:49:37 GMT</getlastmodified></prop><status>HTTP/1.1 200 OK</status></propstat></response>`, href)
		}
		io.WriteString(w, "<response><href>/dir/item</href></response></multistatus>")
	})
	infos, err := c.List(t.Context(), "dir")
	if err != nil || len(infos) != 1 || !infos[0].ModTime.IsZero() {
		t.Fatal(infos, err)
	}
}
