// Package easynet owns the userspace EasyTier host across mihomo reloads.
package easynet

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	et "github.com/easytier/easytier/easytier-go"
	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/adapter/outbound"
	mesh "github.com/metacubex/mihomo/component/easytier"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/secure"
)

type Node struct {
	home   string
	change sync.Mutex
	cfg    *coreapi.EasyTierConfig
	cancel context.CancelFunc
	done   chan struct{}

	mu       sync.RWMutex
	instance *et.Instance
	zone     string
	status   coreapi.EasyTierStatus
}

func NewNode(home string) *Node {
	return &Node{home: home, status: coreapi.EasyTierStatus{Source: "off", BackendState: "Stopped"}}
}

func (n *Node) Close() { _ = n.Configure(nil) }

func (n *Node) Configure(input *coreapi.EasyTierConfig) error {
	n.change.Lock()
	defer n.change.Unlock()
	if input == nil || !input.Enabled {
		input = nil
	}
	if reflect.DeepEqual(input, n.cfg) {
		return nil
	}
	// Preparing an invalid replacement must not disturb the live network.
	var c coreapi.EasyTierConfig
	var document, id string
	if input != nil {
		c = *input
		c.Peers = slices.Clone(c.Peers)
		c.ProxyNetworks = slices.Clone(c.ProxyNetworks)
		c.ExitNodes = slices.Clone(c.ExitNodes)
		c.Forwards = slices.Clone(c.Forwards)
		var err error
		document, err = render(c)
		if err != nil {
			return err
		}
		profile := c.ID
		if profile == "" {
			profile = "network:" + c.NetworkName
			if c.ConfigServer != "" {
				profile = "web:" + c.ConfigServer
			}
		}
		id, err = identity(n.home, profile)
		if err != nil {
			return err
		}
	}
	if n.cancel != nil {
		n.cancel()
		<-n.done
		n.cancel, n.cfg = nil, nil
	}
	if input == nil {
		n.publish(nil, coreapi.EasyTierStatus{Source: "off", BackendState: "Stopped"})
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	n.cfg, n.cancel, n.done = &c, cancel, make(chan struct{})
	n.mu.Lock()
	n.zone = mesh.NormalizeZone(c.TLDDNSZone)
	n.mu.Unlock()
	n.publish(nil, pending("Starting", ""))
	go func() {
		defer close(n.done)
		for delay := time.Second; ctx.Err() == nil; delay = min(2*delay, 30*time.Second) {
			start := time.Now()
			err := n.run(ctx, c, id, document)
			if ctx.Err() != nil {
				return
			}
			if time.Since(start) > time.Minute {
				delay = time.Second
			}
			if errors.Is(err, errNativeSetup) {
				n.publish(nil, pending("Stopped", errNativeSetup.Error()))
				return // never cycle adapters on a persistent address conflict
			}
			n.publish(nil, pending("Retrying", publicError(err, c)))
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
	}()
	return nil
}

// Never publish backend errors, which can contain decoded tokens, TOML,
// query strings, or fragments of peer URLs rather than just the full values.
func publicError(err error, c coreapi.EasyTierConfig) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	switch message {
	case "could not initialize EasyTier host", "could not start EasyTier configuration client",
		"could not start EasyTier network; check address and peer configuration", "EasyTier instance stopped",
		"EasyTier node status unavailable", "EasyTier route status unavailable", "EasyTier peer status unavailable":
	default:
		message = "EasyTier connection or port forwarding failed"
	}
	for _, secret := range append([]string{c.ConfigServer, c.NetworkSecret}, c.Peers...) {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[redacted]")
		}
	}
	return message
}

var errNativeSetup = errors.New("EasyTier TUN unavailable: check the service, network adapter and subnet conflicts")

// IsOverlayIPv4 reports whether addr is a usable EasyTier overlay address.
// Overlay addresses are private (RFC1918, e.g. 10.x or 192.168.x) or CGNAT,
// never public unicast, so netip's IsGlobalUnicast must not gate them.
func IsOverlayIPv4(addr netip.Addr) bool {
	return addr.Is4() && !addr.IsUnspecified() && !addr.IsLoopback() && !addr.IsMulticast()
}

func render(c coreapi.EasyTierConfig) (string, error) {
	if c.NativeTUN {
		if c.DHCP || c.ConfigServer != "" || len(c.Forwards)+len(c.ExitNodes)+len(c.ProxyNetworks) != 0 {
			return "", errors.New("EasyTier TUN needs a dedicated manual network without port forwarding")
		}
		if _, err := nativePrefix(c.IPv4); err != nil {
			return "", err
		}
	}
	if c.ControlVia != "" && c.ControlVia == c.ProxyName {
		return "", errors.New("EasyTier cannot use itself as control proxy")
	}
	type binding struct {
		inbound  bool
		protocol string
		port     uint16
	}
	seen := make(map[binding]bool)
	for _, f := range c.Forwards {
		if err := validateForward(f); err != nil {
			return "", err
		}
		key := binding{f.Inbound, f.Protocol, f.ListenPort}
		if seen[key] {
			return "", errors.New("duplicate EasyTier forwarding port")
		}
		seen[key] = true
	}
	if c.ConfigServer != "" {
		if strings.Contains(c.ConfigServer, "://") {
			u, err := url.Parse(c.ConfigServer)
			if err != nil || (u.Scheme != "tcp" && u.Scheme != "udp") || u.Hostname() == "" || strings.Trim(u.Path, "/") == "" {
				return "", errors.New("EasyTier configuration server requires a TCP or UDP URL with a token")
			}
		} else if strings.TrimSpace(c.ConfigServer) == "" {
			return "", errors.New("missing EasyTier configuration token")
		}
		return "", nil
	}
	if c.IPv4 != "" {
		if ip, err := mesh.ParseNodeIPv4(c.IPv4); err != nil || !IsOverlayIPv4(ip) {
			return "", errors.New("invalid EasyTier IPv4 address")
		}
	}
	for _, raw := range c.ProxyNetworks {
		if prefix, err := netip.ParsePrefix(raw); err != nil || !prefix.Addr().Is4() {
			return "", errors.New("invalid EasyTier proxy network")
		}
	}
	for _, raw := range c.Peers {
		if u, err := url.Parse(raw); err != nil || u.Scheme == "" || u.Hostname() == "" {
			return "", errors.New("invalid EasyTier peer URL")
		}
	}
	acceptDNS := false
	cfg := mesh.Config{
		NetworkName: c.NetworkName, NetworkSecret: c.NetworkSecret, Hostname: c.Hostname,
		IPv4: c.IPv4, DHCP: c.DHCP, Peers: c.Peers, ProxyNetworks: c.ProxyNetworks,
		ExitNodes: c.ExitNodes, TLDDNSZone: c.TLDDNSZone, AcceptDNS: &acceptDNS,
		LatencyFirst: &c.LatencyFirst, EnableKCPProxy: &c.EnableKCP, EnableQUICProxy: &c.EnableQUIC,
		EnableEncryption: c.Encryption, PrivateMode: c.PrivateMode, MTU: c.MTU,
	}
	if c.NativeTUN && cfg.MTU == 0 {
		cfg.MTU = nativeMTU
	}
	doc, err := cfg.RenderTOML()
	if err != nil {
		return "", errors.New("invalid EasyTier network name or peer list")
	}
	return mesh.ApplyRequiredFlags(doc), nil
}

// Only a random UUID is stored. Profile identifiers are never path components.
func identity(home, profile string) (string, error) {
	if home == "" {
		return "", errors.New("missing EasyTier state directory")
	}
	if err := os.MkdirAll(home, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(home, fmt.Sprintf("et-%x.id", sha256.Sum256([]byte(profile))))
	b, err := os.ReadFile(path)
	if err == nil {
		id, err := uuid.FromString(strings.TrimSpace(string(b)))
		if err != nil {
			return "", errors.New("invalid saved EasyTier identity")
		}
		return id.String(), nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	id, err := uuid.NewV4()
	if err != nil {
		return "", err
	}
	return id.String(), secure.WriteFileAtomic(path, []byte(id.String()), 0600)
}

func pending(state, message string) coreapi.EasyTierStatus {
	return coreapi.EasyTierStatus{Source: "embedded", BackendState: state, Error: message}
}

func (n *Node) publish(i *et.Instance, st coreapi.EasyTierStatus) {
	n.mu.Lock()
	n.instance, n.status = i, st
	n.mu.Unlock()
}

func (n *Node) Status() coreapi.EasyTierStatus {
	n.mu.RLock()
	defer n.mu.RUnlock()
	st := n.status
	st.Routes = slices.Clone(st.Routes)
	st.Peers = slices.Clone(st.Peers)
	for i := range st.Peers {
		st.Peers[i].Routes = slices.Clone(st.Peers[i].Routes)
	}
	return st
}

func (n *Node) run(ctx context.Context, c coreapi.EasyTierConfig, id, doc string) error {
	opts := outbound.BasicOption{DialerProxy: c.ControlVia, TunnelForAPI: tunnel.Tunnel}
	h, err := et.New(ctx, et.Options{Platform: mesh.Services(opts.NewDialer(nil)), LogWriter: &guestLog{}})
	if err != nil {
		return errors.New("could not initialize EasyTier host")
	}
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = h.Close(stop)
	}()
	var web *et.WebClient
	if c.ConfigServer != "" {
		web, err = h.ConnectWebClient(ctx, et.WebClientOptions{Endpoint: c.ConfigServer, MachineID: id, Hostname: c.Hostname, SecureMode: true})
		if err != nil {
			return errors.New("could not start EasyTier configuration client")
		}
	} else {
		i, err := h.CreateInstanceTOML(ctx, "mygo", id, doc)
		if err != nil || i.Start(ctx) != nil {
			return errors.New("could not start EasyTier network; check address and peer configuration")
		}
	}
	var active *et.Instance
	var deviceFailed <-chan error
	release := func() {}
	defer func() { release() }()
	for ctx.Err() == nil {
		instances := h.Instances()
		var next *et.Instance
		if len(instances) == 1 && instances[0].State() == et.StateRunning {
			next = instances[0]
		}
		if next != active {
			release()
			active = next
			deviceFailed = nil
			if active != nil {
				life, cancel := context.WithCancel(ctx)
				release = cancel
				var stop func()
				if c.NativeTUN {
					stop, deviceFailed, err = startNative(life, active, c.IPv4)
					if err != nil {
						return errNativeSetup
					}
				} else {
					go drain(life, active)
					go drainEvents(life, active)
					stop, err = forwardAll(life, active, c.Forwards)
					if err != nil {
						return err
					}
				}
				release = func() { cancel(); stop() }
			}
		}
		switch {
		case active != nil:
			st, err := snapshot(ctx, active)
			if err != nil {
				return err
			}
			n.publish(active, st)
		case web == nil:
			return errors.New("EasyTier instance stopped")
		case len(instances) > 1:
			// Never route traffic or share local ports into an arbitrary network.
			n.publish(nil, pending("Waiting", "assign exactly one network to this EasyTier machine"))
		case !web.Connected():
			n.publish(nil, pending("Connecting", ""))
		default:
			n.publish(nil, pending("Waiting", ""))
		}
		select {
		case <-ctx.Done():
		case <-deviceFailed:
			return errNativeSetup
		case <-time.After(2 * time.Second):
		}
	}
	return ctx.Err()
}

// No OS TUN: keep the guest's bounded raw packet queue from filling.
func drain(ctx context.Context, i *et.Instance) {
	for {
		if _, err := i.ReceivePacket(ctx); err != nil {
			return
		}
	}
}

// drainEvents forwards the instance's best-effort events (peer added or
// removed, connection state) to the core log, so a network that never
// joins is diagnosable from the app's log page.
func drainEvents(ctx context.Context, i *et.Instance) {
	events := i.Events()
	if events == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-events:
			if !ok {
				return
			}
			if event.Kind == "peer_added" || event.Kind == "peer_removed" {
				log.Infoln("[EasyTier] %s: %s", event.Kind, event.Message)
			} else {
				log.Debugln("[EasyTier] %s: %s", event.Kind, event.Message)
			}
		}
	}
}

// guestLog forwards the EasyTier core's stdout lines to the mihomo log,
// splitting on newlines and dropping the empty ones.
type guestLog struct {
	mu   sync.Mutex
	rest string
}

func (g *guestLog) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	data := g.rest + string(p)
	for {
		idx := strings.IndexByte(data, '\n')
		if idx < 0 {
			g.rest = data
			return len(p), nil
		}
		line := strings.TrimSpace(data[:idx])
		data = data[idx+1:]
		if line != "" {
			log.Infoln("[EasyTier] %s", line)
		}
	}
}
