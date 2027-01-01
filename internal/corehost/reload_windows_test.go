//go:build windows

package corehost

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// mihomo registers process-wide listeners, paths and a singleton cache.db.
// Run it in its own process as in production. The parent owns the disposable
// home, so even an early test failure cannot leave a locked file behind.
func TestLiveReloadKeepsProxyAndDNS(t *testing.T) {
	const child = "MYGO_TEST_RELOAD_HOME"
	if os.Getenv(child) == "" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestLiveReloadKeepsProxyAndDNS$", "-test.timeout=40s")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		cmd.Env = append(os.Environ(), child+"="+t.TempDir())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated core: %v\n%s", err, out)
		}
		return
	}
	boot := coreapi.Bootstrap{Home: os.Getenv(child), Socket: `\\.\pipe\mygo-reload-` + rand.Text(), Mode: "sidecar", OwnerUID: -1, LogLevel: "error", ExitWithStdin: true}
	in, end := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- Serve(boot, in) }()
	defer func() {
		_ = end.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(8 * time.Second):
			t.Error("timeout stopping core")
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	c := coreapi.New(boot.Socket)
	defer c.Close()
	var initial coreapi.Health
	var err error
	for range 80 {
		initial, err = c.Health(ctx)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || initial.PID != os.Getpid() {
		t.Fatal(initial, err)
	}
	// Reserve distinct loopback ports; Mixed and DNS need both transports.
	reserve := func(udp bool) net.Listener {
		t.Helper()
		for range 10 {
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			if udp {
				p, e := net.ListenPacket("udp4", l.Addr().String())
				if e != nil {
					_ = l.Close()
					continue
				}
				_ = p.Close()
			}
			return l
		}
		t.Fatal("no free TCP/UDP pair")
		return nil
	}
	mixed, resolver, dashboard, conflict := reserve(true), reserve(true), reserve(false), reserve(false)
	defer conflict.Close()
	port := mixed.Addr().(*net.TCPAddr).Port
	dnsAddr, public := resolver.Addr().String(), dashboard.Addr().String()
	_ = mixed.Close()
	_ = resolver.Close()
	_ = dashboard.Close()
	web := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 2 * time.Second}
	checkHTTP := func(path, key string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", "http://"+public+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := web.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s: want %d got %d", path, want, res.StatusCode)
		}
	}
	config := func(key, listen string, i int) string {
		return fmt.Sprintf(`mixed-port: %d
mode: rule
log-level: error
allow-lan: false
bind-address: 127.0.0.1
external-controller: %s
secret: %s
ipv6: false
geo-auto-update: false
hosts:
  check.invalid: 192.0.2.%d
dns:
  enable: true
  ipv6: false
  listen: %s
  use-hosts: true
  use-system-hosts: false
  default-nameserver: [127.0.0.1:1]
  nameserver: [127.0.0.1:1]
proxies: []
rules: ['MATCH,REJECT']
`, port, public, key, i, listen)
	}
	query := func(i int) {
		t.Helper()
		for _, proto := range []string{"udp", "tcp"} {
			m := new(dns.Msg)
			m.SetQuestion("check.invalid.", dns.TypeA)
			resp, _, err := (&dns.Client{Net: proto, Timeout: time.Second}).ExchangeContext(ctx, m, dnsAddr)
			if err != nil || len(resp.Answer) != 1 {
				t.Fatalf("%d %s query: %v %v", i, proto, resp, err)
			}
			if ip, ok := resp.Answer[0].(*dns.A); !ok || ip.A.String() != fmt.Sprintf("192.0.2.%d", i) {
				t.Fatalf("%d %s outdated DNS %v", i, proto, resp.Answer)
			}
		}
	}
	previous := "none"
	for i := 1; i <= 12; i++ {
		key, id := rand.Text(), fmt.Sprintf("op-%d", i)
		res, err := c.Apply(ctx, coreapi.ApplyRequest{ID: id, Config: config(key, dnsAddr, i)})
		if err != nil || res.ID != id || res.MixedError != "" || !res.MixedChecked || res.MixedPort != port || res.MixedRepairPort != port || res.TunEnabled == nil || *res.TunEnabled || len(res.Warnings) > 0 {
			t.Fatalf("apply %d: %+v %v", i, res, err)
		}
		checkHTTP("/version", key, 200)
		checkHTTP("/version", previous, 401)
		checkHTTP(coreapi.PathHealth, key, 404)
		query(i)
		_, err = c.Apply(ctx, coreapi.ApplyRequest{ID: "busy", Config: config(rand.Text(), conflict.Addr().String(), 201)})
		var api *coreapi.APIError
		if !errors.As(err, &api) || api.Status != 409 || api.BindRetryID != "busy" {
			t.Fatalf("busy address %v", err)
		}
		if free, err := c.BindAvailable(ctx, "busy"); err != nil || free {
			t.Fatalf("DNS port unexpectedly free: %v", err)
		}
		if _, err := c.BindAvailable(ctx, id); err == nil {
			t.Fatal("unrelated revision could probe")
		}
		if i == 12 {
			_ = conflict.Close()
			if free, err := c.BindAvailable(ctx, "busy"); err != nil || !free {
				t.Fatalf("DNS recovery not observed: %v", err)
			}
		}
		checkHTTP("/version", key, 200)
		query(i)
		if err = c.RepairMixed(ctx, "busy"); err == nil {
			t.Fatal("uncommitted ID accepted")
		}
		if err = c.RepairMixed(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err = coreapi.ProbeMixed(ctx, port); err != nil {
			t.Fatal(err)
		}
		current, err := c.ApplyStatus(ctx, id)
		if err != nil || current.PID != initial.PID || !current.StartedAt.Equal(initial.StartedAt) || current.Receipt == nil || current.Receipt.ID != id || current.Receipt.ConfigHash != res.ConfigHash || !current.Receipt.MixedChecked || current.Stage != "" {
			t.Fatalf("wrong identity %v %v", current, err)
		}
		previous = key
	}
}
