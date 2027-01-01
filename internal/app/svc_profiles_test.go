package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"rsc.io/qr"
)

func TestDecodeQRCode(t *testing.T) {
	const want = "vmess://example"
	code, err := qr.Encode(want, qr.M)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeQRCode(code.PNG())
	if err != nil {
		t.Fatalf("decodeQRCode returned an error: %v", err)
	}
	if got != want {
		t.Fatalf("decoded QR payload %q, want %q", got, want)
	}
}

func TestIsSubscriptionURL(t *testing.T) {
	// A proxy shared as a link carries its user: "name:secret@".
	user := "name" + ":" + "secret" + "@"
	cases := map[string]bool{
		"https://sub.example.com/api/v1/client/subscribe?flag=clash": true,
		"https://example.com":                          true,
		"http://example.com/clash.yaml#profile":        true,
		"http://" + user + "1.2.3.4:8080#HTTP node":    false,
		"https://1.2.3.4:443#TLS node":                 false,
		"http://" + user + "1.2.3.4:8080":              false,
		"vmess://eyJ2IjoiMiJ9":                         false,
		"https://a.example.com\nhttps://b.example.com": false,
	}
	for text, want := range cases {
		if got := isSubscriptionURL(text); got != want {
			t.Errorf("isSubscriptionURL(%q) = %v, want %v", text, got, want)
		}
	}
}

const testSubYAML = `proxies:
  - {name: HK, type: ss, server: hk.example, port: 443, cipher: aes-128-gcm, password: secret}
proxy-groups:
  - {name: Proxy, type: select, proxies: [HK, DIRECT]}
rules:
  - MATCH,Proxy
`

func newTestProfilesService(t *testing.T) (Profiles, *profiles.Manager) {
	t.Helper()
	sealer, err := secure.NewSealer(secure.RandomBytes(32), nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := profiles.Open(t.TempDir(), sealer)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	close(ready)
	a := &App{
		ready:    ready,
		profiles: mgr,
	}
	return Profiles{a: a}, mgr
}

func TestProfilesUpdateAllConcurrent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fail-503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/fail-500":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			time.Sleep(40 * time.Millisecond)
			fmt.Fprint(w, testSubYAML+"# refreshed "+r.URL.Path+"\n")
		}
	}))
	defer srv.Close()

	svc, mgr := newTestProfilesService(t)
	items := []profiles.Profile{
		{UID: "local-1", Type: profiles.TypeLocal, Name: "Local"},
		{UID: "ok-1", Type: profiles.TypeRemote, URL: srv.URL + "/ok-1", Updated: 1},
		{UID: "ok-2", Type: profiles.TypeRemote, URL: srv.URL + "/ok-2", Updated: 1},
		{UID: "ok-3", Type: profiles.TypeRemote, URL: srv.URL + "/ok-3", Updated: 1},
		{UID: "ok-4", Type: profiles.TypeRemote, URL: srv.URL + "/ok-4", Updated: 1},
		{UID: "fail-1", Type: profiles.TypeRemote, URL: srv.URL + "/fail-503", Updated: 1},
		{UID: "fail-2", Type: profiles.TypeRemote, URL: srv.URL + "/fail-500", Updated: 1},
	}
	for i := range items {
		p := items[i]
		if err := mgr.UpsertItem(&p, p.UID, []byte(testSubYAML)); err != nil {
			t.Fatal(err)
		}
	}

	failed, err := svc.UpdateAll(t.Context())
	if err != nil {
		t.Fatalf("UpdateAll returned unexpected error: %v", err)
	}
	if len(failed) != 2 {
		t.Fatalf("failed = %v, want 2 entries", failed)
	}
	if !strings.Contains(failed["fail-1"], "503") {
		t.Errorf("failed[fail-1] = %q, want 503 error", failed["fail-1"])
	}
	if !strings.Contains(failed["fail-2"], "500") {
		t.Errorf("failed[fail-2] = %q, want 500 error", failed["fail-2"])
	}
	for _, uid := range []string{"ok-1", "ok-2", "ok-3", "ok-4"} {
		if _, exists := failed[uid]; exists {
			t.Errorf("unexpected failure for %s: %s", uid, failed[uid])
		}
		data, err := mgr.Content(uid)
		if err != nil {
			t.Fatalf("Content(%s): %v", uid, err)
		}
		if !strings.Contains(string(data), "# refreshed /"+uid) {
			t.Errorf("profile %s was not updated: %s", uid, string(data))
		}
	}
}

func TestProfilesUpdateAllStalledDoesNotBlockHealthy(t *testing.T) {
	stalledStarted := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stalled" {
			close(stalledStarted)
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, testSubYAML+"# healthy "+r.URL.Path+"\n")
	}))
	defer srv.Close()

	svc, mgr := newTestProfilesService(t)
	uids := []string{"stalled", "healthy-1", "healthy-2", "healthy-3"}
	for _, uid := range uids {
		path := "/" + uid
		p := profiles.Profile{UID: uid, Type: profiles.TypeRemote, URL: srv.URL + path, Updated: 1}
		if err := mgr.UpsertItem(&p, p.UID, []byte(testSubYAML)); err != nil {
			t.Fatal(err)
		}
	}

	healthyDone := make(chan string, 3)
	mgr.OnChange = func(uid string, content bool) {
		if content && strings.HasPrefix(uid, "healthy-") {
			healthyDone <- uid
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	type res struct {
		failed map[string]string
		err    error
	}
	done := make(chan res, 1)
	go func() {
		f, err := svc.UpdateAll(ctx)
		done <- res{failed: f, err: err}
	}()

	select {
	case <-stalledStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled request did not start")
	}

	for range 3 {
		select {
		case <-healthyDone:
		case <-time.After(2 * time.Second):
			t.Fatal("healthy profile was blocked by stalled endpoint in UpdateAll")
		}
	}

	cancel()
	got := <-done
	if !errors.Is(got.err, context.Canceled) {
		t.Fatalf("UpdateAll must report batch cancellation: %v", got.err)
	}
	if len(got.failed) != 1 || got.failed["stalled"] == "" {
		t.Fatalf("failed = %v, want only stalled profile", got.failed)
	}
}

func TestProfilesUpdateAllReportsCanceledQueuedProfiles(t *testing.T) {
	const n = profiles.DefaultUpdateConcurrency + 2
	started := make(chan string, n)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- r.URL.Path
		<-r.Context().Done()
	}))
	defer srv.Close()

	svc, mgr := newTestProfilesService(t)
	uids := make([]string, n)
	for i := range uids {
		uid := fmt.Sprintf("queued-%d", i)
		uids[i] = uid
		p := profiles.Profile{UID: uid, Type: profiles.TypeRemote, URL: srv.URL + "/" + uid, Updated: 1}
		if err := mgr.UpsertItem(&p, uid, []byte(testSubYAML)); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type result struct {
		failed map[string]string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		failed, err := svc.UpdateAll(ctx)
		done <- result{failed, err}
	}()
	for range profiles.DefaultUpdateConcurrency {
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			t.Fatal("workers did not start")
		}
	}
	cancel()
	var got result
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("batch did not stop")
	}
	if !errors.Is(got.err, context.Canceled) || len(got.failed) != n {
		t.Fatalf("UpdateAll = %v, %v; want failure for every profile", got.failed, got.err)
	}
	for _, uid := range uids[profiles.DefaultUpdateConcurrency:] {
		p, err := mgr.Get(uid)
		if err != nil || p.LastError != "" || got.failed[uid] != context.Canceled.Error() {
			t.Fatalf("unattempted %s: result=%q LastError=%q err=%v", uid, got.failed[uid], p.LastError, err)
		}
	}
}
