// Package sysproxy sets the operating system's proxy: the setting
// browsers and most applications follow.
package sysproxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"
)

// Proxy is a system proxy setting.
type Proxy struct {
	Enabled bool   `json:"enabled"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	// Bypass lists hosts and networks that skip the proxy.
	Bypass []string `json:"bypass"`
	// PAC is the URL of a proxy auto-configuration script, used instead of
	// Host and Port when set.
	PAC string `json:"pac,omitempty"`
	// WinINet may also have a per-protocol map or auto-detection active.
	// Neither can be represented by the single endpoint shown in the UI.
	competing bool
}

// Server returns host:port.
func (p Proxy) Server() string { return net.JoinHostPort(p.Host, strconv.Itoa(p.Port)) }

// Matches compares active endpoints, not bypass lists. A bypass-only edit
// is not permission for the guard to overwrite independent OS settings;
// some backends cannot even read back the list.
func (p Proxy) Matches(sys Proxy) bool {
	if p.Enabled != sys.Enabled {
		return false
	}
	if !p.Enabled {
		return true
	}
	if sys.competing {
		return false
	}
	if p.PAC != "" {
		return sys.PAC == p.PAC && sys.Host == "" && sys.Port == 0
	}
	return sys.PAC == "" && strings.EqualFold(sys.Host, p.Host) && sys.Port == p.Port
}

// NetworkBypass translates validated mesh prefixes for the native proxy.
// WinINet accepts host wildcards rather than CIDR. Split on the next octet
// boundary, never widening e.g. a /23 to the containing /16.
func NetworkBypass(prefixes []string) []string {
	if runtime.GOOS != "windows" {
		return prefixes
	}
	return windowsNetworks(prefixes)
}

// Conservative budget for automatic additions. Never truncate user entries.
const maxWindowsBypassBytes = 1800

var defaultBypassIPv4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("127.0.0.0/8"),
}

func inDefaultBypass(goos string, p netip.Prefix) bool {
	if !p.Addr().Is4() || (goos != "windows" && goos != "darwin" && goos != "linux") {
		return false
	}
	addr := p.Masked().Addr()
	if goos != "windows" && addr.IsLoopback() {
		return p.Bits() == 32 && addr == netip.MustParseAddr("127.0.0.1")
	}
	for _, def := range defaultBypassIPv4 {
		if p.Bits() >= def.Bits() && def.Contains(addr) {
			return true
		}
	}
	return false
}

// AppendNetworkBypass also reports complete networks omitted for lack of
// space. The caller can warn without treating a working proxy as disabled.
func AppendNetworkBypass(dst, prefixes []string, skipDefault bool) (entries, omitted []string) {
	return appendNetworkBypassForOS(runtime.GOOS, dst, prefixes, skipDefault)
}

func appendNetworkBypassForOS(goos string, dst, prefixes []string, skipDefault bool) (entries, omitted []string) {
	seen := make(map[string]bool, len(dst)+len(prefixes))
	used := 0
	for i, s := range dst {
		seen[s] = true
		if i > 0 {
			used++
		}
		used += len(s)
	}
	if goos != "windows" {
		for _, raw := range prefixes {
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				if p.Bits() == 0 || (skipDefault && inDefaultBypass(goos, p)) {
					continue
				}
				s := p.Masked().String()
				if !seen[s] {
					seen[s] = true
					dst = append(dst, s)
				}
			}
		}
		return dst, nil
	}

	// Policy priority can carve a /24 out of a /10. Both can still be
	// system bypasses. Reassemble their exact union before expanding any
	// WinINet wildcards; never round a CIDR out to a wider block.
	var union netipx.IPSetBuilder
	for _, raw := range prefixes {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err == nil && p.Addr().Is4() && p.Bits() > 0 && !(skipDefault && inDefaultBypass(goos, p)) {
			union.AddPrefix(p)
		}
	}
	set, err := union.IPSet()
	if err != nil {
		return dst, prefixes
	}
	type candidate struct {
		prefix  netip.Prefix
		entries []string
	}
	var cands []candidate
	for _, p := range set.Prefixes() {
		if p.Bits() == 0 {
			omitted = append(omitted, p.String())
			continue
		}
		cands = append(cands, candidate{prefix: p, entries: windowsPrefix(p)})
	}
	// Fit specific host/subnet routes before broad CGNAT/supernet splits.
	sort.SliceStable(cands, func(i, j int) bool {
		return len(cands[i].entries) < len(cands[j].entries)
	})
	for _, c := range cands {
		var add []string
		extra := 0
		for _, e := range c.entries {
			if seen[e] {
				continue
			}
			if len(dst)+len(add) > 0 {
				extra++
			}
			extra += len(e)
			add = append(add, e)
		}
		if len(add) == 0 {
			continue
		}
		if used+extra > maxWindowsBypassBytes {
			omitted = append(omitted, c.prefix.String())
			continue
		}
		for _, e := range add {
			seen[e] = true
		}
		dst = append(dst, add...)
		used += extra
	}
	return dst, omitted
}

func windowsNetworks(prefixes []string) []string {
	var out []string
	for _, raw := range prefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
			continue
		}
		out = append(out, windowsPrefix(p)...)
	}
	return out
}

func windowsPrefix(p netip.Prefix) []string {
	octets := (p.Bits() + 7) / 8
	count := 1 << (8*octets - p.Bits())
	out := make([]string, 0, count)
	addr := p.Masked().Addr().As4()
	for range count {
		host := netip.AddrFrom4(addr).String()
		if octets < 4 {
			host = strings.TrimSuffix(host, strings.Repeat(".0", 4-octets)) + ".*"
		}
		out = append(out, host)
		addr[octets-1]++
	}
	return out
}

// ParseBypass splits a list of hosts written with commas, semicolons or
// new lines.
func ParseBypass(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// Set applies a setting; a disabled one turns the proxy off.
func Set(p Proxy) error {
	if !p.Enabled {
		return setDirect()
	}
	if p.PAC != "" {
		return setPAC(p.PAC)
	}
	return setManual(p)
}

// Get reads the system's setting.
func Get() (Proxy, error) { return get() }

// Guard sets the proxy again whenever the system's setting stops matching,
// as when another app changed it.
type Guard struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	wake   atomic.Pointer[chan struct{}] // immutable channel per watch, never closed
	// OnFail fires once per streak of five or more failed checks.
	// OnRepair receives the previous OS setting after a successful repair.
	OnRepair func(Proxy)
	OnFail   func(error)
	// OnContention reports bursts and sustained slower takeovers.
	// Only bursts slow repairs; neither kind stops the guard.
	OnContention func()
}

// Watch starts guarding want every interval; it replaces a previous watch.
func (g *Guard) Watch(want Proxy, interval time.Duration) {
	g.WatchWith(want, interval, Set)
}

// WatchWith keeps automatic repairs on the same backup path as user actions.
func (g *Guard) WatchWith(want Proxy, interval time.Duration, write func(Proxy) error) {
	g.watchWith(want, interval, Get, write, watchProxyChanges)
}

// WatchFenced binds a new write authority before every potentially slow
// OS read. Keeping the watch alive preserves its contention and backoff
// history even as the application replaces its core or configuration.
func (g *Guard) WatchFenced(want Proxy, interval time.Duration, bind func() func(Proxy) error) {
	g.watchBound(want, interval, Get, bind, watchProxyChanges)
}

func (g *Guard) watchWith(want Proxy, interval time.Duration, read func() (Proxy, error), write func(Proxy) error, listen func(context.Context) <-chan struct{}) {
	g.watchBound(want, interval, read, func() func(Proxy) error { return write }, listen)
}

func (g *Guard) watchBound(want Proxy, interval time.Duration, read func() (Proxy, error), bind func() func(Proxy) error, listen func(context.Context) <-chan struct{}) {
	if interval <= 0 {
		g.Stop()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	g.mu.Lock()
	if g.cancel != nil {
		g.cancel()
	}
	wake := make(chan struct{}, 1)
	g.cancel = cancel
	g.wake.Store(&wake)
	onFail, onRepair, onContention := g.OnFail, g.OnRepair, g.OnContention
	g.mu.Unlock()
	go func() {
		t := time.NewTimer(interval)
		defer t.Stop()
		const warnAfter = 5
		delay, ceiling := interval, max(interval, time.Minute)
		failures := 0
		var changes <-chan struct{}
		if listen != nil {
			changes = listen(ctx)
		}
		pending := false
		var lastRepair, notBefore time.Time
		var cooldown time.Duration
		repairs := 0
		// Keep warning history separate from the short write cooldown.
		const warningWindow = 5 * time.Minute
		var recent [warnAfter]time.Time
		var lastWarning time.Time
		warnedInBurst := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				// Treat resume like a change notification, not a new watch.
				// Preserve contention history and failed-write backoff.
				if !pending && failures == 0 {
					pending = true
					t.Reset(max(250*time.Millisecond, time.Until(notBefore)))
				}
				continue
			case _, open := <-changes:
				if !open {
					// Observer shutdown must not create a hot loop or disable
					// independent polling for the rest of the session.
					changes = nil
					continue
				}
				// Coalesce a multi-value OS edit without letting a flood of
				// notifications postpone the check or defeat failure backoff.
				if !pending && failures == 0 {
					pending = true
					t.Reset(max(250*time.Millisecond, time.Until(notBefore)))
				}
				continue
			case <-t.C:
				pending = false
			}
			if ctx.Err() != nil {
				return
			}
			previous, changed, err := g.reconcile(ctx, want, read, bind())
			if ctx.Err() != nil {
				return
			}
			if err == context.Canceled {
				// The watch is still live, but a concurrent switch or observation
				// prevented the write. Re-read soon, even with a long poll interval.
				t.Reset(min(time.Second, interval))
				continue
			}
			if err != nil {
				failures++
				if failures == warnAfter && onFail != nil {
					onFail(err)
				}
				if failures >= warnAfter && delay < ceiling {
					delay = min(2*delay, ceiling)
				}
			} else {
				failures, delay = 0, interval
				if changed {
					// Our own notification may see a healthy route between two
					// takeovers. Only a quiet period ends a contention burst.
					now := time.Now()
					if now.Sub(lastRepair) >= 30*time.Second {
						repairs = 0
						warnedInBurst = false
						cooldown = min(time.Second, interval)
					}
					lastRepair = now
					repairs++
					if repairs >= warnAfter {
						cooldown = min(2*max(time.Second, cooldown), 15*time.Second)
					}
					copy(recent[:], recent[1:])
					recent[warnAfter-1] = now
					sustained := now.Sub(recent[0]) <= warningWindow && now.Sub(lastWarning) >= warningWindow
					if !warnedInBurst && (repairs == warnAfter || sustained) && onContention != nil {
						warnedInBurst = true
						lastWarning = now
						onContention()
					}
					notBefore = now.Add(cooldown)
					if onRepair != nil {
						onRepair(previous)
					}
				}
			}
			// Neither notifications nor short poll intervals can bypass the
			// cooldown. Stop cancels the timer without waiting for it.
			t.Reset(max(delay, time.Until(notBefore)))
		}
	}()
}

// Stop can cancel a slow read, but waits for a write already in progress.
func (g *Guard) reconcile(ctx context.Context, want Proxy, read func() (Proxy, error), write func(Proxy) error) (Proxy, bool, error) {
	cur, err := read()
	if err != nil || want.Matches(cur) {
		return cur, false, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if ctx.Err() != nil {
		return cur, false, ctx.Err()
	}
	err = write(want)
	return cur, err == nil, err
}

// CheckOnWake never waits on a slow native write. A concurrent wake
// remains queued until this generation can re-read the actual OS route.
func (g *Guard) CheckOnWake() {
	if wake := g.wake.Load(); wake != nil {
		select {
		case *wake <- struct{}{}:
		default:
		}
	}
}

// Stop stops guarding.
func (g *Guard) Stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cancel != nil {
		g.cancel()
		g.cancel = nil
		g.wake.Store(nil)
	}
}

// PACServer serves a proxy auto-configuration script on the loopback.
type PACServer struct {
	mu     sync.Mutex
	script string
	srv    *http.Server
	url    string
}

// Serve starts serving script (or updates it) and returns its URL.
func (s *PACServer) Serve(script string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.script = script
	if s.srv != nil {
		return s.url, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:33331")
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", err
		}
	}
	s.srv = &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler:           http.HandlerFunc(s.servePAC),
	}
	s.url = fmt.Sprintf("http://%s/commands/pac", ln.Addr())
	srv := s.srv
	go func() { _ = srv.Serve(ln) }()
	return s.url, nil
}

func (s *PACServer) servePAC(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/commands/pac" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	script := s.script
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		_, _ = fmt.Fprint(w, script)
	}
}

// Close stops serving.
func (s *PACServer) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.srv != nil {
		_ = s.srv.Close()
		s.srv = nil
		s.url, s.script = "", ""
	}
}

// RenderPAC fills a script's placeholders.
func RenderPAC(script, host string, port int) string {
	return strings.NewReplacer("%mixed-port%", strconv.Itoa(port), "%proxy-host%", host).Replace(script)
}
