// Package easynet owns EasyTier network access across mihomo reloads.
//
// External runs the official easytier-core binary as a child process, so a
// config.toml written for the EasyTier CLI or GUI works unchanged: WebSocket
// peers, a real TUN device, encryption and every other flag the embedded
// WASM host cannot express are all preserved. mihomo only routes around it.
package easynet

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// easyTierVersion is the upstream release the external core is fetched from.
const easyTierVersion = "v2.7.2"

// External owns the easytier-core process and its status.
type External struct {
	home   string
	change sync.Mutex
	cfg    *coreapi.EasyTierConfig

	mu       sync.RWMutex
	status   coreapi.EasyTierStatus
	cancel   context.CancelFunc
	done     chan struct{}
	rpc      string
}

// NewExternal returns a stopped external-core owner rooted at home.
func NewExternal(home string) *External {
	return &External{home: home, status: coreapi.EasyTierStatus{Source: "off", BackendState: "Stopped"}}
}

// Close stops the core.
func (e *External) Close() { _ = e.Configure(nil) }

// Status returns the latest snapshot.
func (e *External) Status() coreapi.EasyTierStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	st := e.status
	st.Peers = append([]coreapi.EasyTierPeer(nil), st.Peers...)
	st.Routes = append([]string(nil), st.Routes...)
	return st
}

// Configure starts, replaces or stops the core. A change re-writes the
// config and restarts the process; disabling stops it.
func (e *External) Configure(input *coreapi.EasyTierConfig) error {
	e.change.Lock()
	defer e.change.Unlock()
	if input == nil || !input.Enabled || strings.TrimSpace(input.ConfigTOML) == "" {
		input = nil
	}
	if e.cfg == nil && input == nil {
		return nil
	}
	if input != nil && e.cfg != nil && reflect.DeepEqual(*e.cfg, *input) {
		return nil
	}
	if e.cancel != nil {
		e.cancel()
		<-e.done
		e.cancel, e.done = nil, nil
	}
	e.cfg = input
	e.setStatus(coreapi.EasyTierStatus{Source: "external", BackendState: "Stopped"})
	if input == nil {
		return nil
	}
	rpc := strings.TrimSpace(input.RPCPortal)
	if rpc == "" {
		rpc = "127.0.0.1:15888"
	}
	e.rpc = rpc
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel, e.done = cancel, make(chan struct{})
	go e.run(ctx, *input)
	return nil
}

func (e *External) setStatus(st coreapi.EasyTierStatus) {
	e.mu.Lock()
	e.status = st
	e.mu.Unlock()
}

// run keeps the core process alive and reads its status until ctx ends.
func (e *External) run(ctx context.Context, cfg coreapi.EasyTierConfig) {
	defer close(e.done)
	corePath, cliPath, err := e.ensureBinaries(ctx)
	if err != nil {
		e.setStatus(coreapi.EasyTierStatus{Source: "external", BackendState: "Stopped", Error: err.Error()})
		return
	}
	configPath := filepath.Join(e.home, "easytier-core.toml")
	if err := writeFileAtomic(configPath, []byte(strings.TrimSpace(cfg.ConfigTOML)+"\n"), 0o600); err != nil {
		e.setStatus(coreapi.EasyTierStatus{Source: "external", BackendState: "Stopped", Error: "write EasyTier config: " + err.Error()})
		return
	}
	go e.poll(ctx, cliPath)
	for delay := time.Second; ctx.Err() == nil; delay = min(2*delay, 15*time.Second) {
		start := time.Now()
		e.setStatus(coreapi.EasyTierStatus{Source: "external", BackendState: "Starting"})
		err := e.runOnce(ctx, corePath, configPath)
		if ctx.Err() != nil {
			return
		}
		e.setStatus(coreapi.EasyTierStatus{Source: "external", BackendState: "Retrying", Error: "EasyTier core exited: " + err.Error()})
		if time.Since(start) > time.Minute {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// runOnce starts the core and waits for it to exit, streaming its output
// to the mihomo log.
func (e *External) runOnce(ctx context.Context, corePath, configPath string) error {
	cmd := exec.CommandContext(ctx, corePath, "-c", configPath, "-r", e.rpc)
	hideExternal(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start easytier-core: %w", err)
	}
	go forwardGuestLog(stdout)
	return cmd.Wait()
}

// poll reads the core's status through easytier-cli every two seconds.
// Failures are ignored: while the core is starting its RPC portal is not up
// yet, and while it is down the run loop already reports the error, so a
// transient CLI failure must not scribble a bogus error over the status.
func (e *External) poll(ctx context.Context, cliPath string) {
	for ctx.Err() == nil {
		if st, err := readCLIStatus(ctx, cliPath, e.rpc); err == nil {
			e.setStatus(st)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// forwardGuestLog forwards the core's stdout lines to the mihomo log.
func forwardGuestLog(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			log.Infoln("[EasyTier] %s", line)
		}
	}
}

// readCLIStatus runs easytier-cli against the core and maps its JSON to the
// app's status, from the real 2.7.x CLI output.
func readCLIStatus(ctx context.Context, cliPath, rpc string) (coreapi.EasyTierStatus, error) {
	query := func(command string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, cliPath, "-p", rpc, "-o", "json", command)
		return cmd.Output()
	}
	nodeData, err := query("node")
	if err != nil {
		return coreapi.EasyTierStatus{}, fmt.Errorf("easytier-cli node: %w", err)
	}
	peerData, _ := query("peer")
	routeData, _ := query("route")
	return parseCLIStatus(nodeData, peerData, routeData)
}

// parseCLIStatus maps the easytier-cli JSON of node, peer and route to the
// app's status, from the real 2.7.x CLI output.
func parseCLIStatus(nodeData, peerData, routeData []byte) (coreapi.EasyTierStatus, error) {
	var node etNode
	if err := json.Unmarshal(nodeData, &node); err != nil {
		return coreapi.EasyTierStatus{}, fmt.Errorf("easytier-cli node: %w", err)
	}
	st := coreapi.EasyTierStatus{Source: "external", BackendState: "Running", Hostname: node.Hostname}
	if ip, err := parseOverlayAddr(node.IPv4Addr); err == nil {
		st.IPv4 = ip
	}
	if st.IPv4 == "" {
		st.BackendState = "Waiting"
		st.Error = "EasyTier core has no virtual IPv4 yet"
	}
	// Peers first, for their hostname and traffic. The CLI's `cost` column
	// says "p2p" for a direct connection and "relay(N)" through a relay.
	if len(peerData) > 0 {
		var peers []etPeer
		if json.Unmarshal(peerData, &peers) == nil {
			for _, p := range peers {
				ip, err := parseOverlayAddr(p.IPv4)
				if err != nil || ip == st.IPv4 {
					continue
				}
				st.Peers = append(st.Peers, coreapi.EasyTierPeer{
					Hostname: p.Hostname, IPv4: ip,
					// A peer is direct when the routing cost is 1 ("p2p") or it
					// has a point-to-point connection (tcp/udp/quic/wg). The
					// cost can still read "relay(N)" while a direct tunnel is
					// up (e.g. latency_first picked the relay), so the actual
					// connection protocol is the truth for the label.
					Direct:    p.Cost == "p2p" || hasDirectTunnel(p.TunnelProto),
					LatencyMS: atoiLoose(p.LatMS), RxBytes: parseHumanSize(p.RxBytes), TxBytes: parseHumanSize(p.TxBytes),
				})
			}
		}
	}
	// Routes carry the proxy networks and peer latency; merge into peers.
	if len(routeData) > 0 {
		var routes []etRoute
		if json.Unmarshal(routeData, &routes) == nil {
			byIP := map[string]int{}
			for i := range st.Peers {
				byIP[st.Peers[i].IPv4] = i
			}
			for _, r := range routes {
				if r.IPv4 == "" {
					continue
				}
				ip, err := parseOverlayAddr(r.IPv4)
				if err != nil || ip == st.IPv4 {
					continue
				}
				idx, ok := byIP[ip]
				if !ok {
					idx = len(st.Peers)
					st.Peers = append(st.Peers, coreapi.EasyTierPeer{IPv4: ip, Hostname: r.Hostname})
					byIP[ip] = idx
				}
				p := &st.Peers[idx]
				if p.Hostname == "" {
					p.Hostname = r.Hostname
				}
				// The route's path latency is the live measurement to the
				// peer and wins over the CLI's own lat_ms.
				if r.PathLatency > 0 {
					p.LatencyMS = int(r.PathLatency)
				}
				for _, cidr := range splitCSV(r.ProxyCIDRs) {
					if cidr != "" {
						p.Routes = append(p.Routes, cidr)
						st.Routes = append(st.Routes, cidr)
					}
				}
			}
		}
	}
	st.Routes = dedupeSort(st.Routes)
	return st, nil
}

type etNode struct {
	PeerID   uint32 `json:"peer_id"`
	IPv4Addr string `json:"ipv4_addr"`
	Hostname string `json:"hostname"`
}

type etPeer struct {
	IPv4        string `json:"ipv4"`
	Hostname    string `json:"hostname"`
	Cost        string `json:"cost"`
	LatMS       string `json:"lat_ms"`
	RxBytes     string `json:"rx_bytes"`
	TxBytes     string `json:"tx_bytes"`
	TunnelProto string `json:"tunnel_proto"`
}

type etRoute struct {
	IPv4        string  `json:"ipv4"`
	Hostname    string  `json:"hostname"`
	ProxyCIDRs  string  `json:"proxy_cidrs"`
	PathLatency float64 `json:"path_latency"`
}

// parseOverlayAddr accepts a bare address or a CIDR.
func parseOverlayAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty")
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() {
		return "", errors.New("not an IPv4 address")
	}
	return ip.String(), nil
}

func atoiLoose(s string) int {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return 0
	}
	var n int
	for _, r := range s {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// hasDirectTunnel reports whether the CLI's tunnel_proto list (a
// comma-joined set such as "tcp,wss" or "udp6") contains a point-to-point
// transport, which is what makes a peer direct rather than relayed.
func hasDirectTunnel(protos string) bool {
	for _, p := range strings.Split(protos, ",") {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "txt-")
		p = strings.TrimSuffix(p, "6")
		switch p {
		case "tcp", "udp", "wg", "quic":
			return true
		}
	}
	return false
}

// parseHumanSize decodes the humanized byte counts the CLI prints, such as
// "1.50 MB", "3.2 KB" or "768 B" (SI, 1000-based, as humansize DECIMAL).
func parseHumanSize(s string) uint64 {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return 0
	}
	// Split the trailing unit from the leading number.
	i := 0
	for i < len(s) && (s[i] == '.' || s[i] >= '0' && s[i] <= '9') {
		i++
	}
	numPart := strings.TrimSpace(s[:i])
	unit := strings.ToUpper(strings.TrimSpace(s[i:]))
	val, err := strconv.ParseFloat(numPart, 64)
	if err != nil {
		return 0
	}
	var mul float64 = 1
	switch unit {
	case "KB":
		mul = 1e3
	case "MB":
		mul = 1e6
	case "GB":
		mul = 1e9
	case "TB":
		mul = 1e12
	case "PB":
		mul = 1e15
	case "B", "":
		mul = 1
	default:
		return 0
	}
	return uint64(val * mul)
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func dedupeSort(in []string) []string {
	slices.Sort(in)
	return slices.Compact(in)
}
