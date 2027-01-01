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
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"golang.org/x/net/publicsuffix"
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
	return enhance.ValidMeshHost(host)
}

var peerFakeRange = netip.MustParsePrefix("198.18.0.0/15")

func validPeerIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Is4() && ip.IsGlobalUnicast() && !peerFakeRange.Contains(ip)
}

// Keep private names as explicit DIRECT / real-IP endpoints, but never
// bootstrap them through public DNS or reuse a cached public answer.
func publicPeerName(host string, privateZones ...string) bool {
	if !validPeerHost(host) || !strings.Contains(host, ".") {
		return false
	}
	host = strings.ToLower(host)
	for _, zone := range []string{"et.net", "ts.net", "local", "localdomain", "lan", "internal", "intranet", "private", "corp", "home", "arpa", "onion", "i2p"} {
		if host == zone || strings.HasSuffix(host, "."+zone) {
			return false
		}
	}
	for _, zone := range privateZones {
		if host == zone || strings.HasSuffix(host, "."+zone) {
			return false
		}
	}
	return true
}

func (c *peerDNSCache) endpoints(info easynet.ConfigInfo, refresh context.Context, privateZones ...string) (addrs, hosts []string) {
	for _, peer := range append(info.Peer, info.Peers...) {
		u, err := url.Parse(peer.URI)
		if err != nil || u.Scheme == "" {
			continue
		}
		host := strings.TrimSuffix(u.Hostname(), ".")
		if ip, err := netip.ParseAddr(host); err == nil {
			if validPeerIP(ip) {
				addrs = append(addrs, ip.Unmap().String()+"/32")
			}
		} else if validPeerHost(host) {
			hosts = append(hosts, strings.ToLower(host))
		}
	}
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	if c != nil && len(hosts) != 0 {
		var public []string
		for _, host := range hosts {
			if publicPeerName(host, privateZones...) {
				public = append(public, host)
			}
		}
		if refresh != nil && len(public) > 0 {
			c.refresh(refresh, public)
		}
		c.mu.Lock()
		now := c.clock()
		remaining := maxLearnedRoutes
		for _, host := range public {
			if entry := c.entries[host]; now.Before(entry.expires) {
				n := min(remaining, len(entry.routes))
				addrs = append(addrs, entry.routes[:n]...)
				remaining -= n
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
	slices.Sort(routes)
	routes = slices.Compact(routes)
	if len(routes) > 32 {
		routes = slices.Clone(routes[:32])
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
	if !publicPeerName(host) {
		return nil
	}
	// An unknown single-label suffix is usually a private DNS root.
	// Multi-label PSL entries (e.g. dynamic DNS providers) are public
	// even when they are in the private section rather than ICANN's.
	if suffix, icann := publicsuffix.PublicSuffix(strings.ToLower(host)); !icann && !strings.Contains(suffix, ".") {
		return nil
	}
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
