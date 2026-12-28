package app

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/easynet"
)

const (
	peerLookupRetry = 30 * time.Second
	peerLookupTTL   = 5 * time.Minute
	peerMaxAge      = 30 * time.Minute
)

// Cache only DNS answers. A profile's peer set always comes from its own
// TOML; a late answer cannot restore a removed host or another profile.
type peerDNSCache struct {
	mu      sync.Mutex
	entries map[string]peerAnswer
	now     func() time.Time
	lookup  func(context.Context, string) []netip.Addr
}

type peerAnswer struct {
	routes   []string
	next     time.Time
	expires  time.Time
	inFlight bool
}

func (c *peerDNSCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func validPeerHost(host string) bool {
	if len(host) > 253 || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	letter := false
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z':
				letter = true
			case r == '-' || r >= '0' && r <= '9':
			default:
				return false
			}
		}
	}
	return letter
}

var peerFakeRange = netip.MustParsePrefix("198.18.0.0/15")

func validPeerIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return easynet.IsOverlayIPv4(ip) && !peerFakeRange.Contains(ip)
}

func (c *peerDNSCache) endpoints(info easynet.ConfigInfo, refresh context.Context) (addrs, hosts []string) {
	for _, peer := range append(info.Peer, info.Peers...) {
		u, err := url.Parse(peer.URI)
		if err != nil || u.Scheme == "" {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if ip, err := netip.ParseAddr(host); err == nil {
			if validPeerIP(ip) {
				addrs = append(addrs, ip.Unmap().String()+"/32")
			}
		} else if validPeerHost(host) {
			hosts = append(hosts, host)
		}
	}
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	if c != nil && len(hosts) != 0 {
		if refresh != nil {
			c.refresh(refresh, hosts)
		}
		c.mu.Lock()
		now := c.clock()
		for _, host := range hosts {
			if entry := c.entries[host]; now.Before(entry.expires) {
				addrs = append(addrs, entry.routes...)
			}
		}
		c.mu.Unlock()
	}
	slices.Sort(addrs)
	return slices.Compact(addrs), hosts
}

func (c *peerDNSCache) refresh(parent context.Context, hosts []string) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]peerAnswer)
	}
	now := c.clock()
	for host, entry := range c.entries {
		if !entry.inFlight && !now.Before(entry.expires) && !now.Before(entry.next) {
			delete(c.entries, host)
		}
	}
	c.mu.Unlock()

	// A single deadline and bounded workers even for a large offline profile.
	// Reserve only jobs actually started, so the rest can run next tick.
	var wg sync.WaitGroup
	jobs := make(chan string, len(hosts))
	for _, host := range hosts {
		jobs <- host
	}
	close(jobs)
	for range min(4, len(hosts)) {
		wg.Go(func() {
			for host := range jobs {
				if ctx.Err() != nil {
					return
				}
				c.refreshHost(parent, ctx, host)
			}
		})
	}
	wg.Wait()
}

func (c *peerDNSCache) refreshHost(parent, ctx context.Context, host string) {
	c.mu.Lock()
	entry := c.entries[host]
	if entry.inFlight || c.clock().Before(entry.next) {
		c.mu.Unlock()
		return
	}
	entry.inFlight = true
	c.entries[host] = entry
	c.mu.Unlock()

	lookup := c.lookup
	if lookup == nil {
		lookup = directPeerLookup
	}
	var routes []string
	for _, ip := range lookup(ctx, host) {
		if validPeerIP(ip) {
			routes = append(routes, ip.Unmap().String()+"/32")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry.inFlight = false
	if parent.Err() == nil {
		now := c.clock()
		entry.next = now.Add(peerLookupRetry)
		if len(routes) != 0 && ctx.Err() == nil {
			entry.routes = routes
			entry.next = now.Add(peerLookupTTL)
			entry.expires = now.Add(peerMaxAge)
		}
	}
	c.entries[host] = entry
}

func directPeerLookup(ctx context.Context, host string) []netip.Addr {
	for _, server := range []string{"223.5.5.5:53", "119.29.29.29:53", "8.8.8.8:53", "1.1.1.1:53"} {
		if ctx.Err() != nil {
			break
		}
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server)
		}}
		job, cancel := context.WithTimeout(ctx, 480*time.Millisecond)
		ips, err := r.LookupNetIP(job, "ip4", host+".")
		cancel()
		if err == nil && slices.ContainsFunc(ips, validPeerIP) {
			return ips
		}
	}
	return nil
}
