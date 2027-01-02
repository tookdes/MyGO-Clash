package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/e2e"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
)

// TCP and UDP have separate ephemeral allocators. Retain both sockets
// until the handoff: DNS probes and UDP traffic can otherwise take a port
// between checking availability and injecting the intentional conflict.
func reserveLocalPair(t *testing.T) (net.Listener, net.PacketConn) {
	t.Helper()
	for range 16 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udp, err := net.ListenPacket("udp4", ln.Addr().String())
		if err == nil {
			t.Cleanup(func() { ln.Close(); udp.Close() })
			return ln, udp
		}
		_ = ln.Close()
	}
	t.Fatal("cannot reserve a local TCP/UDP port")
	return nil, nil
}

// A new connection per request, with no direct fallback, cookies or system
// proxy. The origin transforms the entire upload, not just a health token.
func localOrigin(t *testing.T, network, addr string) string {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		if network == "tcp6" && os.Getenv("GITHUB_ACTIONS") != "true" {
			t.Logf("IPv6 loopback unavailable: %v", err)
			return ""
		}
		t.Fatal(err)
	}
	server := &http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
		if err != nil || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for i := range data {
			data[i] ^= 0xa5
		}
		_, _ = w.Write(data)
	})}
	go server.Serve(ln)
	t.Cleanup(func() { _ = server.Close() })
	return "http://" + ln.Addr().String() + "/payload"
}

func transferViaMixed(ctx context.Context, proxy, target string) error {
	u, err := url.Parse(proxy)
	if err != nil {
		return err
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != u.Host {
				return nil, fmt.Errorf("unexpected direct dial to %s", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	body := make([]byte, 64<<10+37)
	rand.Read(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	got, err := io.ReadAll(io.LimitReader(res.Body, int64(len(body)+1)))
	if err != nil || res.StatusCode != http.StatusOK || len(got) != len(body) {
		return fmt.Errorf("response: HTTP %d, %d bytes: %v", res.StatusCode, len(got), err)
	}
	for i, b := range body {
		if got[i] != b^0xa5 {
			return fmt.Errorf("corrupt response at byte %d", i)
		}
	}
	return nil
}

func localDNS(addr string, revision int) string {
	return fmt.Sprintf(`hosts:
  v4.invalid: 192.0.2.%d
  v6.invalid: '2001:db8::%d'
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter: [v4.invalid, v6.invalid]
  ipv6: true
  listen: %s
  use-hosts: true
  use-system-hosts: false
  default-nameserver: [127.0.0.1:1]
  nameserver: [127.0.0.1:1]
`, revision, revision, addr)
}

func checkLocalDNS(t *testing.T, ctx context.Context, addr string, revision int) {
	t.Helper()
	for _, proto := range []string{"tcp4", "udp4"} {
		for _, q := range []struct {
			name string
			kind uint16
			ip   string
		}{
			{"v4.invalid.", dns.TypeA, fmt.Sprintf("192.0.2.%d", revision)},
			{"v6.invalid.", dns.TypeAAAA, fmt.Sprintf("2001:db8::%d", revision)},
		} {
			client := dns.Client{Net: proto, Timeout: 2 * time.Second}
			resp, _, err := client.ExchangeContext(ctx, new(dns.Msg).SetQuestion(q.name, q.kind), addr)
			if err != nil || len(resp.Answer) != 1 {
				t.Fatalf("%s %s: %v %v", proto, q.name, resp, err)
			}
			var ip net.IP
			switch rr := resp.Answer[0].(type) {
			case *dns.A:
				ip = rr.A
			case *dns.AAAA:
				ip = rr.AAAA
			}
			if ip.String() != q.ip {
				t.Fatalf("%s %s: got %s, want %s", proto, q.name, ip, q.ip)
			}
		}
	}
}

func awaitNative(t *testing.T, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond) // observe in-memory transitions only
	}
}

func TestNativeDataPlaneRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	s := newTestCoreService(t)
	nodeA, nodeB := e2e.NewNode(t, "NodeA"), e2e.NewNode(t, "NodeB")
	profile := fmt.Sprintf(`proxies:
  - %s
  - %s
proxy-groups:
  - {name: Route, type: select, proxies: [NodeA, NodeB]}
profile: {store-selected: false}
rules:
  - DOMAIN,recover.invalid,Route
  - IP-CIDR,198.51.100.10/32,Route,no-resolve
  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve
  - IP-CIDR6,::1/128,DIRECT,no-resolve
  - MATCH,REJECT
`, nodeA.YAML(), nodeB.YAML())
	a := isolatedStartupApp(t, s.boot.Socket, profile)
	a.ready = make(chan struct{})
	close(a.ready)
	var osPort atomic.Int32
	a.setSysProxy = func(p sysproxy.Proxy) error {
		osPort.Store(int32(p.Port))
		return nil
	}
	mixed, mixedUDP := reserveLocalPair(t)
	resolver, dnsUDP := reserveLocalPair(t)
	occupied, busy := reserveLocalPair(t)
	firstPort, nextPort := mixed.Addr().(*net.TCPAddr).Port, occupied.Addr().(*net.TCPAddr).Port
	addr := resolver.Addr().String()
	v4 := localOrigin(t, "tcp4", "127.0.0.1:0")
	v6 := localOrigin(t, "tcp6", "[::1]:0")
	configure := func(port, revision int) {
		t.Helper()
		_, _, err := a.settings.Update(func(st *config.Settings) {
			st.Tun.Enabled, st.Clash.AllowLAN, st.Clash.GeoAutoUpdate = false, false, false
			st.SystemProxy.Enabled, st.SystemProxy.Guard = true, false
			st.Clash.MixedPort, st.Clash.IPv6 = port, true
			st.DNS.DefaultOverride, st.DNS.Config = true, localDNS(addr, revision)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(stage string, port, revision int, node e2e.Node) {
		t.Helper()
		p := a.probe()
		if p == nil || p.proxy != fmt.Sprintf("http://127.0.0.1:%d", port) || int(osPort.Load()) != port || a.snapshot().Tun {
			t.Fatalf("%s: proxy not published correctly: %v, os=%d, core=%+v", stage, p, osPort.Load(), a.core.State())
		}
		if err := transferViaMixed(ctx, p.proxy, v4); err != nil {
			t.Fatalf("%s HTTP: %v", stage, err)
		}
		if v6 != "" {
			if err := transferViaMixed(ctx, fmt.Sprintf("socks5://127.0.0.1:%d", port), v6); err != nil {
				t.Fatalf("%s SOCKS5 IPv6: %v", stage, err)
			}
		}
		checkLocalDNS(t, ctx, addr, revision)
		node.CheckMixed(t, ctx, fmt.Sprintf("127.0.0.1:%d", port), addr)
		t.Logf("%s: verified TCP, UDP, fake IP via %s and DNS revision %d", stage, node.Name, revision)
	}
	configure(firstPort, 1)
	_ = mixed.Close()
	_ = mixedUDP.Close()
	_ = resolver.Close()
	_ = dnsUDP.Close()
	if err := a.core.Start(ctx, coremgr.ServiceLauncher{Client: s}); err != nil {
		t.Fatal(err)
	}
	check("startup", firstPort, 1, nodeA)
	// Same process, same Checks context, identical YAML and listener port:
	// only the intent generation distinguishes this replacement. Exercise
	// the real IPC reload before testing the more obvious session switch.
	prior := a.runtimeFence()
	priorSession, _ := a.core.Checks()
	beforeReload, err := prior.client.Health(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.applyConfig(ctx); err != nil {
		t.Fatal("same-intent reload", err)
	}
	current := a.runtimeFence()
	if prior.current(a) || current.intent <= prior.intent || prior.client != current.client || prior.session != current.session || priorSession.Err() != nil {
		t.Fatal("reload was not fenced within the current session")
	}
	afterReload, err := current.client.Health(ctx)
	if err != nil || afterReload.ConfigHash != beforeReload.ConfigHash || afterReload.AppliedAt.Equal(beforeReload.AppliedAt) || afterReload.ApplyGate == beforeReload.ApplyGate {
		t.Fatal("same-YAML reload did not commit exactly one new revision", err)
	}
	check("same-session intent replacement", firstPort, 1, nodeA)
	if err := a.selectProxy(ctx, "Route", nodeB.Name); err != nil {
		t.Fatal(err)
	}
	first := a.probe()
	// A resume burst and a Wi-Fi policy change overlap. Exercise the real
	// delayed callback without sleeping the host or opening a Wi-Fi device.
	a.scheduleWake()
	a.scheduleWake()
	blocked, err := a.profiles.Create(ctx, profiles.NewProfile{Type: profiles.TypeLocal, Name: "blocked", Content: "proxies: []\nproxy-groups: []\nrules: ['MATCH,REJECT']\n"})
	if err != nil {
		t.Fatal(err)
	}
	original, _ := a.profiles.Current()
	a.applyWiFiRule("guest", &config.WiFiRule{ProfileUID: blocked.UID})
	if a.snapshot().ProfileUID != blocked.UID || a.core.Client() != first.client || first.ctx.Err() == nil {
		t.Fatal("Wi-Fi switch did not retire just the previous checks")
	}
	if _, err := first.client.Health(ctx); err != nil || transferViaMixed(ctx, first.proxy, v4) == nil {
		t.Fatal("negative control: expected a healthy core but a rejected transfer", err)
	}
	a.applyWiFiRule("home", &config.WiFiRule{ProfileUID: original.UID})
	awaitNative(t, "coalesced wake", func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.wakeTimer == nil
	})
	a.startMu.Lock() // claimWake clears the timer just before the check
	a.startMu.Unlock()
	check("wake and Wi-Fi switch", firstPort, 1, nodeB)
	if a.core.Client() != first.client || a.snapshot().ProfileUID != original.UID {
		t.Fatal("wake replaced a working core or undid the network policy")
	}

	// Keep a connection alive across a rejected candidate and half-bind.
	// Invalid rules pass the YAML shape check but are rejected by Mihomo.
	const dst = "198.51.100.10:443"
	stream, err := e2e.Connect(ctx, mixed.Addr().String(), "http", dst)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := nodeB.Stream(stream, dst); err != nil {
		t.Fatal(err)
	}
	bad, err := a.profiles.Create(ctx, profiles.NewProfile{Type: profiles.TypeLocal, Name: "invalid rule", Content: "proxies: []\nproxy-groups: []\nrules: ['MYGO-INVALID-RULE,example.invalid,REJECT']\n"})
	if err != nil {
		t.Fatal(err)
	}
	beforeReject, err := first.client.Health(ctx)
	if err != nil || beforeReject.ApplyGate == "" || beforeReject.AppliedAt.IsZero() || !a.core.State().GatedApply {
		t.Fatal("transaction support not negotiated", err)
	}
	var api *coreapi.APIError
	if err := (Profiles{a}).Activate(ctx, bad.UID); !errors.As(err, &api) || api.Status != 400 || api.RejectedID == "" {
		t.Fatalf("expected runtime profile rejection, got %v", err)
	}
	if cur, _ := a.profiles.Current(); cur.UID != original.UID || a.snapshot().ProfileUID != original.UID {
		t.Fatal("profile selection did not roll back")
	}
	refused, err := first.client.ApplyStatus(ctx, api.RejectedID)
	if err != nil || refused.Rejected == nil || refused.Rejected.Status != 400 || refused.Receipt != nil || refused.ApplyGate == beforeReject.ApplyGate || !refused.AppliedAt.Equal(beforeReject.AppliedAt) || refused.ConfigHash != beforeReject.ConfigHash {
		t.Fatal("rejection replayed or replaced the last live commit", err)
	}
	// Simulate a valid but delayed POST decoded after a newer transaction.
	// Without the gate it would close Mixed and replace the routing policy.
	lateID := rand.Text()
	if _, err := first.client.Apply(ctx, coreapi.ApplyRequest{ID: lateID, Gate: beforeReject.ApplyGate, Config: "mixed-port: 0\nrules: ['MATCH,REJECT']\n"}); !errors.As(err, &api) || api.Status != 409 || api.RejectedID != "" || api.ClaimLostID != lateID {
		t.Fatal("stale apply was not fenced before preparation", err)
	}
	if live, err := first.client.Health(ctx); err != nil || live.ApplyGate != refused.ApplyGate || !live.AppliedAt.Equal(beforeReject.AppliedAt) {
		t.Fatal("stale request displaced the running revision", err)
	}
	if err := nodeB.Stream(stream, dst); err != nil {
		t.Fatal("profile rejection interrupted established stream", err)
	}
	check("candidate rollback and stale apply fence", firstPort, 1, nodeB)

	// The candidate's TCP port is free but UDP is held. Neither the test OS
	// proxy nor the real DNS responder may move until the full commit.
	_ = occupied.Close()
	configure(nextPort, 2)
	if err := a.applyConfig(ctx); !errors.As(err, &api) || api.Status != 409 || api.BindRetryID == "" {
		t.Fatalf("expected bind conflict, got %v", err)
	}
	if h, err := first.client.ApplyStatus(ctx, api.BindRetryID); err != nil || h.Rejected == nil || !h.Rejected.BindRetry || h.Rejected.ID != api.BindRetryID || h.Rejected.Status != 409 || !h.AppliedAt.Equal(beforeReject.AppliedAt) {
		t.Fatal("lost bind rejection or mutated the previous commit", err)
	}
	if free, err := first.client.BindAvailable(ctx, api.BindRetryID); err != nil || free {
		t.Fatal("failed to identify occupied port", err)
	}
	check("only UDP occupied", firstPort, 1, nodeB)
	if err := nodeB.Stream(stream, dst); err != nil {
		t.Fatal("UDP bind conflict interrupted established TCP", err)
	}
	_ = busy.Close()
	awaitNative(t, "automatic rebind", func() bool { return int(osPort.Load()) == nextPort && a.snapshot().Ready })
	check("automatic rebind", nextPort, 2, nodeB)
	if !mixedPortAvailable(ctx, firstPort) || a.core.Client() != first.client {
		t.Fatal("rebind retained the old port or restarted the process")
	}

	// Kill the child by its actual handle. The service reports an unexpected
	// exit only after Wait. No test call to Restart, Start or Apply follows.
	old := a.probe()
	child, starts := s.current()
	if starts != 1 || child.cmd.Process.Pid != a.core.State().PID {
		t.Fatal("lost core identity before crash")
	}
	inFlight, err := e2e.Connect(ctx, busy.LocalAddr().String(), "socks5", dst)
	if err != nil {
		t.Fatal(err)
	}
	defer inFlight.Close()
	if err := nodeB.Stream(inFlight, dst); err != nil {
		t.Fatal(err)
	}
	// Leave one incomplete frame on the verified data path.
	if _, err := inFlight.Write(make([]byte, 32<<10)); err != nil {
		t.Fatal(err)
	}
	if err := child.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if _, err := inFlight.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatalf("killed core did not tear down its TCP stream: %v", err)
	}
	// SIGKILL prevents the race detector from setting its own exit code.
	// Wait for both output streams to drain before checking the old core.
	select {
	case <-child.done:
		if bytes.Contains(child.log.Bytes(), []byte("WARNING: DATA RACE")) {
			t.Errorf("data race before core crash:\n%s", child.log.String())
		}
	case <-ctx.Done():
		t.Fatal("did not reap the killed core", ctx.Err())
	}
	awaitNative(t, "route withdrawal after crash", func() bool { return old.ctx.Err() != nil && osPort.Load() == 0 && a.probe() == nil })
	awaitNative(t, "supervised restart", func() bool { return a.core.Client() != nil && int(osPort.Load()) == nextPort })
	replacement, starts := s.current()
	if starts != 2 || replacement == child || a.core.State().Restarts != 1 || a.core.Client() == old.client || a.core.Configured(old.client, errors.New("late apply")) {
		t.Fatalf("wrong restart or stale callback accepted: %+v", a.core.State())
	}
	if _, err := old.client.Health(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("old client reached reused endpoint: %v", err)
	}
	check("core crash and stale callback", nextPort, 2, nodeB)

	// Simulate the service disappearing: its write end is lost. The child
	// must exit by itself. A new service identity must not trigger takeover.
	s.mu.Lock()
	s.status.StartedAt = s.status.StartedAt.Add(time.Second)
	_ = replacement.lease.Close()
	s.mu.Unlock()
	select {
	case <-replacement.done:
		if replacement.err != nil {
			t.Fatal("core did not exit cleanly on EOF", replacement.err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("core survived loss of owner pipe")
	}
	awaitNative(t, "revocation after service replacement", func() bool {
		return a.core.State().Status == coremgr.StatusError && a.core.Control() == nil && osPort.Load() == 0
	})
	if _, starts := s.current(); starts != 2 || a.core.State().Restarts != 1 || a.probe() != nil {
		t.Fatal("took over an unrelated service")
	}
	if !mixedPortAvailable(ctx, nextPort) || !mixedPortAvailable(ctx, resolver.Addr().(*net.TCPAddr).Port) {
		t.Fatal("Mixed or DNS socket survived owner exit")
	}
	if runtime.GOOS != "windows" {
		if _, err := os.Lstat(s.boot.Socket); !os.IsNotExist(err) {
			t.Fatal("stale IPC socket after lease EOF", err)
		}
	}
}
