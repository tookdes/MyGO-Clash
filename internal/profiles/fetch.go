package profiles

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// DefaultUserAgent is sent with subscription requests. Providers look for
// "clash" to answer with a Clash profile, and for "mihomo" or "verge" to
// include the protocols only mihomo supports.
var DefaultUserAgent = "mihomo/1.19 clash-verge/v2.4 MyGO-Clash"

const maxSubscription = 32 << 20

// MaxSubscription is the input byte limit for both file and network imports.
const MaxSubscription = maxSubscription

// A redirect may not change the authority chosen by the user (including
// an explicitly configured loopback Sub-Store), or downgrade TLS.
func subscriptionRedirect(req *http.Request, via []*http.Request) error {
	first := via[0].URL
	if len(via) >= 10 || !strings.EqualFold(req.URL.Host, first.Host) || req.URL.User != nil ||
		(req.URL.Scheme != "https" && req.URL.Scheme != via[len(via)-1].URL.Scheme) {
		return errors.New("unsafe subscription redirect")
	}
	req.Header.Del("Referer")
	return nil
}

func safeHome(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "\\\r\n\t") {
		return ""
	}
	return u.String()
}

// FetchOptions configures a download.
type FetchOptions struct {
	UserAgent string
	Timeout   time.Duration
	Insecure  bool
	// Proxy is the proxy to download through, such as
	// http://127.0.0.1:7897, or "" for direct.
	Proxy string
}

// Fetched is a downloaded subscription.
type Fetched struct {
	Content []byte
	// Name is the file name the provider suggested.
	Name           string
	Usage          *Usage
	UpdateInterval int // minutes, 0 when not suggested
	Home           string
	Converted      bool
	Skipped        int
	Proxies        int
	Groups         int
	cfg            *yamlx.Map // private candidate, not published or shared
}

// Fetch downloads a subscription and checks that it is a profile. Lists
// of share links (vmess://, ss://, trojan://, ...; plain or base64) become
// a profile with a selector and an automatic group.
func Fetch(ctx context.Context, rawURL string, opts FetchOptions) (*Fetched, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("invalid HTTP(S) subscription URL")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 60 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: opts.Insecure, MinVersion: tls.VersionTLS12}
	if opts.Proxy != "" {
		pu, err := url.Parse(opts.Proxy)
		if err != nil || pu.Hostname() == "" || (pu.Scheme != "http" && pu.Scheme != "https" && pu.Scheme != "socks5" && pu.Scheme != "socks5h") {
			return nil, errors.New("invalid subscription proxy URL")
		}
		transport.Proxy = http.ProxyURL(pu)
	} else {
		transport.Proxy = nil // not the system proxy, which may be the app itself
	}
	client := &http.Client{Transport: transport, Timeout: opts.Timeout, CheckRedirect: subscriptionRedirect}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid subscription request")
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = DefaultUserAgent
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, describeNetError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxSubscription+1))
	if err != nil {
		return nil, describeNetError(err)
	}
	if len(body) > MaxSubscription {
		return nil, fmt.Errorf("the subscription is larger than %d MiB", MaxSubscription>>20)
	}

	f := &Fetched{
		Name:  filenameOf(resp.Header.Get("Content-Disposition")),
		Usage: parseUserinfo(resp.Header.Get("Subscription-Userinfo")),
		Home:  safeHome(resp.Header.Get("Profile-Web-Page-Url")),
	}
	if h, err := strconv.ParseFloat(strings.TrimSpace(resp.Header.Get("Profile-Update-Interval")), 64); err == nil && h > 0 && h <= maxInterval/60 {
		f.UpdateInterval = int(h * 60)
	}
	if f.Name == "" {
		f.Name = u.Hostname()
	}
	content, converted, err := Normalize(body)
	if err != nil {
		return nil, err
	}
	f.Content, f.Converted = content, converted
	if converted {
		f.Skipped = len(SkippedLinks(body))
	}
	cfg, err := parseProfile(content)
	if err != nil {
		return nil, errors.New("invalid subscription configuration")
	}
	if err := validateSource(cfg); err != nil {
		return nil, err
	}
	if err := checkFeedTargets(cfg, rawURL); err != nil {
		return nil, err
	}
	f.Proxies, f.Groups = countOf(cfg)
	f.cfg = cfg
	return f, nil
}

func describeNetError(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("subscription download timed out: %w", context.DeadlineExceeded)
	}
	// Even the inner error may quote a malformed Location or proxy URL.
	return errors.New("subscription download failed; check the address, network and TLS settings")
}

// Reject ambiguous input before the runtime's last-key-wins normalization.
// Nested mappings such as provider names are deliberately case-sensitive.
var errDuplicateKey = errors.New("duplicate case-insensitive top-level key")

func parseProfile(data []byte) (*yamlx.Map, error) {
	cfg, err := yamlx.Parse(data)
	if err != nil {
		return nil, err
	}
	lower := enhance.LowercaseKeys(cfg)
	if lower.Len() != cfg.Len() {
		return nil, errDuplicateKey
	}
	return lower, nil
}

// Normalize checks that data is a profile: a Clash configuration, or a
// list of share links, which it converts.
func Normalize(data []byte) (content []byte, converted bool, err error) {
	if len(data) > MaxSubscription {
		return nil, false, errors.New("profile exceeds subscription size limit")
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if cfg, perr := parseProfile(data); errors.Is(perr, errDuplicateKey) {
		return nil, false, perr
	} else if perr == nil {
		if cfg.Has("proxies") || cfg.Has("proxy-providers") || cfg.Has("proxy-groups") || cfg.Has("rules") {
			return data, false, nil
		}
		if cfg.Len() == 0 {
			return nil, false, errors.New("the subscription is empty")
		}
	}
	proxies, _ := ConvertLinks(data)
	if len(proxies) == 0 {
		return nil, false, errors.New("the subscription is not a Clash profile nor a list of share links; check its URL, or that your provider supports Clash")
	}
	return FromProxies(proxies), true, nil
}

// SkippedLinks returns the lines of a list of share links that Normalize
// leaves out because they name no proxy it can read: an unsupported
// scheme, or a link it cannot parse.
func SkippedLinks(data []byte) []string {
	_, skipped := ConvertLinks(data)
	return skipped
}

// HomeCountry is the country of the user, an ISO 3166 code such as "CN"
// or "JP", whose sites the profiles made of share links reach directly.
// The app sets it from the region of the system at start.
var HomeCountry = "CN"

// directRules are the rules that keep LAN traffic, and that of the sites
// of country, off the proxy. Only China has a list of its sites by name.
func directRules(country string) []any {
	country = strings.ToUpper(strings.TrimSpace(country))
	if len(country) != 2 {
		country = "CN"
	}
	if country == "CN" {
		return []any{
			"GEOSITE,private,DIRECT",
			"GEOSITE,cn,DIRECT",
			"GEOIP,private,DIRECT,no-resolve",
			"GEOIP,CN,DIRECT",
		}
	}
	return []any{
		"GEOSITE,private,DIRECT",
		"GEOIP,private,DIRECT,no-resolve",
		"GEOIP," + country + ",DIRECT",
	}
}

// FromProxies builds a profile around proxies: a selector, an automatic
// group picking the fastest, and rules that keep LAN traffic and that of
// the user's country (HomeCountry) off the proxy.
func FromProxies(proxies []map[string]any) []byte {
	cfg := yamlx.NewMap()
	names := []any{}
	list := []any{}
	for _, p := range proxies {
		m := yamlx.FromStd(p).(*yamlx.Map)
		name := m.String("name")
		m.SetFirst("name", name)
		list = append(list, m)
		names = append(names, name)
	}
	cfg.Set("proxies", list)
	cfg.Set("proxy-groups", []any{
		yamlx.MapOf("name", "Proxy", "type", "select", "proxies", append([]any{"Auto", "DIRECT"}, names...)),
		yamlx.MapOf("name", "Auto", "type", "url-test", "proxies", names,
			"url", "https://www.gstatic.com/generate_204", "interval", int64(300), "tolerance", int64(50)),
	})
	cfg.Set("rules", append(directRules(HomeCountry), "MATCH,Proxy"))
	out, _ := yamlx.Marshal(cfg)
	return append([]byte("# Converted from a list of share links by MyGO-Clash\n"), out...)
}

func countOf(cfg *yamlx.Map) (proxies, groups int) {
	return len(cfg.Slice("proxies")), len(cfg.Slice("proxy-groups"))
}

// parseUserinfo reads "upload=1; download=2; total=3; expire=4".
func parseUserinfo(h string) *Usage {
	if h == "" {
		return nil
	}
	var u Usage
	found := false
	for _, part := range strings.FieldsFunc(h, func(r rune) bool { return r == ';' || r == ',' }) {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			// Some providers send fractional bytes or scientific notation.
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || !(f >= 0 && f < 1<<63) {
				continue
			}
			n = int64(f)
		}
		if n < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			u.Upload = n
		case "download":
			u.Download = n
		case "total":
			u.Total = n
		case "expire":
			if n > 253402300799 {
				continue
			} // beyond year 9999
			u.Expire = n
		default:
			continue
		}
		found = true
	}
	if !found || u.Upload > math.MaxInt64-u.Download {
		return nil
	}
	return &u
}

// filenameOf reads the file name of a Content-Disposition header,
// preferring filename* (RFC 5987, which carries non-ASCII names).
func filenameOf(h string) string {
	if h == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(h)
	name := ""
	if err == nil {
		name = params["filename"] // mime decodes filename* into filename
	}
	if name == "" {
		// Malformed headers are common; look for the parameter by hand.
		for _, part := range strings.Split(h, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			switch strings.ToLower(k) {
			case "filename*":
				if _, enc, ok := strings.Cut(v, "''"); ok {
					if dec, err := url.QueryUnescape(enc); err == nil {
						name = dec
					}
				}
			case "filename":
				if name == "" {
					name = strings.Trim(v, `"`)
				}
			}
		}
	}
	name = strings.TrimSpace(name)
	for _, ext := range []string{".yaml", ".yml", ".txt"} {
		if strings.HasSuffix(strings.ToLower(name), ext) {
			name = name[:len(name)-len(ext)]
		}
	}
	if strings.ContainsAny(name, "\r\n\x00") {
		return ""
	}
	return name
}
