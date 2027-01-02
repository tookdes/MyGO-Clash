//go:build linux

package e2e

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/corehost"
	"github.com/mygo-clash/mygo-clash/internal/service"
	"github.com/mygo-clash/mygo-clash/internal/service/netlease"
	"github.com/sagernet/netlink"
)

const testSlug = "mygo-ci-isolated"

// This binary runs as PID 1 in a disposable scratch container. Never use
// service.Layout, create interfaces or send signals on the developer host.
func sandbox() bool {
	host := os.Getenv("MYGO_HOST_NETNS")
	here, err := os.Readlink("/proc/self/ns/net")
	if err != nil || host == "" || host == here || os.Geteuid() != 0 {
		return false
	}
	init, err := os.Readlink("/proc/1/exe")
	return err == nil && init == "/e2e" && os.Args[0] == "/e2e"
}

func TestMain(m *testing.M) {
	if len(os.Args) != 2 || !sandbox() {
		os.Exit(m.Run())
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "core":
		err = corehost.Run(os.Stdin)
	case "fixture-service":
		err = service.Run(ctx, service.Config{Slug: testSlug, Owner: service.CurrentOwner()})
	case "fixture-owner":
		// The real service must pin this process, not the life of the HTTP
		// request. The parent can then kill the owner without closing the core.
		_, err = service.NewClient(testSlug).StartCore(ctx, service.StartRequest{Nonce: rand.Text()})
		if err == nil {
			// An early Status can see the PID before handleStart sees health.
			_, err = os.Stdout.Write([]byte{1})
		}
		if err == nil {
			_, err = io.Copy(io.Discard, os.Stdin)
		}
	default:
		os.Exit(m.Run())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func isolatedGateway(t *testing.T) {
	t.Helper()
	if devices, err := net.Interfaces(); err != nil || len(devices) != 1 || devices[0].Name != "lo" {
		t.Fatalf("expected a loopback-only sandbox, got %v: %v", devices, err)
	}
	link := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "uplink0"}, PeerName: "sink0"}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sink0", "uplink0"} {
		dev, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(dev); err != nil {
			t.Fatal(err)
		}
	}
	addr, err := netlink.ParseAddr("192.0.2.1/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Index, Gw: net.ParseIP("192.0.2.2")}); err != nil {
		t.Fatal(err)
	}
}

func waitService(t *testing.T, client *service.Client, running bool) service.Status {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	for {
		st, err := client.Status(ctx)
		if err == nil && st.CoreRunning == running {
			return st
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for service core running=%t: %+v, %v", running, st, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func table2022(t *testing.T) []netlink.Route {
	t.Helper()
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: 2022}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	return routes
}

func policyRules(t *testing.T) []netlink.Rule {
	t.Helper()
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func TestLinuxIsolatedTUN(t *testing.T) {
	variant := os.Getenv("MYGO_NETNS_STACK")
	stack, redirect := strings.CutSuffix(variant, "-nft")
	if variant == "" {
		t.Skip("run only in the isolated CI container")
	}
	if !sandbox() || os.Getpid() != 1 || (stack != "gvisor" && stack != "system") {
		t.Fatal("refusing to change networking outside the isolated test container")
	}
	isolatedGateway(t)
	var nft *redirectFixture
	var fw *testFirewall
	if redirect {
		nft = newRedirectFixture(t)
		fw = newTestFirewall(t)
	}
	// Same priority and family as an installed rule. The old range sweep
	// removed this unrelated entry even on a clean start.
	foreign := netlink.NewRule()
	foreign.Family, foreign.Priority, foreign.Table = syscall.AF_INET, 9000, 4242
	foreign.Dst = netip.MustParsePrefix("203.0.113.0/24")
	if err := netlink.RuleAdd(foreign); err != nil {
		t.Fatal(err)
	}
	baseline := policyRules(t)
	dir := filepath.Dir(service.Layout(testSlug).CoreSocket)
	journal := filepath.Join(dir, "net-lease.json")
	node := NewNode(t, "NodeA")
	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
	defer cancel()
	launch := func() *exec.Cmd {
		server := exec.CommandContext(ctx, "/e2e", "fixture-service")
		server.Stdout, server.Stderr = os.Stdout, os.Stderr
		if err := server.Start(); err != nil {
			t.Fatal(err)
		}
		return server
	}
	server := launch()
	defer func() {
		if server.ProcessState != nil {
			return
		}
		_ = server.Process.Signal(syscall.SIGTERM)
		if err := server.Wait(); err != nil {
			t.Error(err)
		}
	}()
	client := service.NewClient(testSlug)
	waitService(t, client, false)
	cfg := fmt.Sprintf(`mixed-port: 17897
allow-lan: false
mode: rule
ipv6: false
geo-auto-update: false
tun:
  enable: true
  device: mygo-ci0
  stack: %s
  mtu: 9000
  auto-route: true
  auto-detect-interface: false
  auto-redirect: %t
  iproute2-table-index: 2022
  route-address: ['198.51.100.10/32']
proxies: [%s]
rules: ['IP-CIDR,198.51.100.10/32,NodeA,no-resolve', 'MATCH,REJECT']
`, stack, redirect, node.YAML())
	for i, scenario := range []string{"owner-exit", "core-kill", "service-restart"} {
		crash := scenario != "owner-exit"
		owner := exec.CommandContext(ctx, "/e2e", "fixture-owner")
		owner.Stderr = os.Stderr
		ready, err := owner.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		in, err := owner.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := owner.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = in.Close()
			if owner.ProcessState == nil {
				_ = owner.Process.Kill()
				_ = owner.Wait()
			}
		}()
		var ack [1]byte
		if _, err := io.ReadFull(ready, ack[:]); err != nil || ack[0] != 1 {
			t.Fatal("service failed to start the managed core", err)
		}
		st := waitService(t, client, true)
		core := coreapi.New(client.Addr)
		if redirect && i == 0 {
			bad := strings.Replace(cfg, "mtu: 9000", "mtu: 8900", 1)
			failed, err := core.Apply(ctx, coreapi.ApplyRequest{ID: rand.Text(), Config: bad})
			if err != nil || !fw.resolved.mismatchInjected() || failed.TunState != nil || !failed.MixedChecked || failed.MixedPort != 17897 {
				if data, e := os.ReadFile(service.Layout(testSlug).Logs + "/core.log"); e == nil {
					t.Log(string(data))
				}
				t.Fatalf("expected only TUN to fail on DNS readback: %+v: %v", failed, err)
			}
			if _, err := net.InterfaceByName("mygo-ci0"); err == nil || len(table2022(t)) != 0 || !reflect.DeepEqual(policyRules(t), baseline) {
				t.Fatal("DNS failure leaked a link, route or policy rule")
			}
			if _, err := os.Lstat(journal); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("DNS failure left an active lease", err)
			}
			nft.checkReleased(t)
			fw.check(t, dir, 0, false)
			t.Logf("LINKDNS_ROLLBACK %s: partial setup retired, Mixed healthy", variant)
		}
		res, err := core.Apply(ctx, coreapi.ApplyRequest{ID: rand.Text(), Config: cfg})
		core.Close()
		if err != nil || res.TunState == nil || res.TunState.Table != 2022 || res.TunState.Device != "mygo-ci0" || !res.MixedChecked || res.MixedError != "" {
			if log, e := os.ReadFile(service.Layout(testSlug).Logs + "/core.log"); e == nil {
				t.Log(string(log))
			}
			t.Fatalf("TUN apply: %+v: %v", res, err)
		}
		dev, err := net.InterfaceByName("mygo-ci0")
		routes := table2022(t)
		if err != nil || len(routes) != 1 || routes[0].LinkIndex != dev.Index || routes[0].Dst == nil || routes[0].Dst.String() != "198.51.100.10/32" || reflect.DeepEqual(policyRules(t), baseline) {
			t.Fatalf("missing TUN route or policy: %v, %v", routes, err)
		}
		if info, err := os.Stat(journal); err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("missing or exposed policy journal: %v %v", info, err)
		}
		if err := netlease.Sweep(dir); !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatalf("live owner did not exclude a sweep: %v", err)
		}
		active := policyRules(t)
		if len(active) <= len(baseline) {
			t.Fatal("no additional policy rules during TUN operation")
		}
		found := false
		for _, r := range active {
			if r.Table == foreign.Table && r.Priority == foreign.Priority && r.Dst == foreign.Dst {
				found = true
			}
		}
		if !found {
			t.Fatal("foreign policy rule was lost on startup")
		}
		const dst = "198.51.100.10:443"
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", dst)
		if err != nil {
			t.Fatal(err)
		}
		err = node.Stream(c, dst)
		c.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := node.Datagram(ctx, "", dst); err != nil {
			t.Fatal(err)
		}
		if redirect {
			nft.checkActive(t)
			fw.check(t, dir, i+1, true)
			fw.resolved.check(t, i+2, dev.Index, res.TunState.Addresses)
			t.Logf("LINKDNS_BOUND %s %s: verified simulated resolved settings on current ifindex", variant, scenario)
		}
		t.Logf("%s: real TUN TCP/UDP through service core %d", variant, st.CorePID)
		if crash {
			proc, err := os.FindProcess(st.CorePID)
			if err != nil {
				t.Fatal(err)
			}
			defer proc.Release()
			if now, err := client.Status(ctx); err != nil || now.CoreID == "" || now.CoreID != st.CoreID || now.CorePID != st.CorePID || now.PID != server.Process.Pid || st.CorePID <= 1 {
				t.Fatal("service no longer owns this child", err)
			}
			if scenario == "service-restart" {
				// Stop the reaper before the core dies so only the next
				// service process can clean the persisted journal.
				if err := server.Process.Signal(syscall.SIGSTOP); err != nil {
					t.Fatal(err)
				}
				var status syscall.WaitStatus
				if _, err := syscall.Wait4(server.Process.Pid, &status, syscall.WUNTRACED, nil); err != nil || !status.Stopped() {
					t.Fatal("could not suspend isolated service", err)
				}
			}
			if err := proc.Kill(); err != nil {
				t.Fatal(err)
			}
			if scenario == "service-restart" {
				if err := server.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				_ = server.Wait()
				if _, err := syscall.Wait4(st.CorePID, nil, 0, nil); err != nil {
					t.Fatal("isolated PID 1 did not reap orphan", err)
				}
				if len(policyRules(t)) <= len(baseline) {
					t.Fatal("restart fixture did not leave any policy debt")
				}
				if redirect {
					nft.checkReleased(t)        // before any service can perform a sweep
					fw.check(t, dir, i+1, true) // zone still needs the next service to recover it
				}
				server = launch()
				client = service.NewClient(testSlug)
			}
		} else {
			if err := owner.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = owner.Wait()
		}
		st = waitService(t, client, false)
		if st.PID != server.Process.Pid || (scenario == "core-kill") != (st.CoreError != "") {
			t.Fatalf("unexpected exit classification (crash=%t): %s", crash, st.CoreError)
		}
		if st.NetLeasePending {
			t.Fatalf("%s: service reported an unresolved rule lease", scenario)
		}
		if _, err := net.InterfaceByName("mygo-ci0"); err == nil || len(table2022(t)) != 0 {
			t.Fatal("TUN interface or table 2022 survived core exit")
		}
		if after := policyRules(t); !reflect.DeepEqual(after, baseline) {
			t.Fatalf("%s changed policy baseline: before=%+v after=%+v", scenario, baseline, after)
		}
		if _, err := os.Lstat(journal); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s failed to retire the journal: %v", scenario, err)
		}
		if redirect {
			nft.checkReleased(t)
			fw.check(t, dir, i+1, false)
			t.Logf("ZONELEASE_CLEAN %s %s: simulated firewalld D-Bus, confirmed add/remove and journal retired", variant, scenario)
			t.Logf("NFTLEASE_CLEAN %s %s: redirected TCP counted; both foreign tables preserved", variant, scenario)
		}
		t.Logf("NETLEASE_CLEAN %s %s: %d -> %d -> %d, foreign priority 9000 preserved", variant, scenario, len(baseline), len(active), len(baseline))
	}
}
