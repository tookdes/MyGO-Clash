package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Each Linux desktop key is independently restorable, including a write
// that timed out after taking effect. Service pins the store, not the CLI
// version: both KConfig versions operate on kioslaverc.
type desktopBackend struct {
	desktop   string
	has       func(string) bool
	run       func(context.Context, string, ...string) (string, error)
	ctx       context.Context
	notifyKDE bool
}

func (b *desktopBackend) beginOperation(parent context.Context) func() {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	b.ctx = ctx
	return func() {
		defer cancel()
		// Notify once, after the complete update or rollback, never in
		// the middle of writing a mixture of old and new endpoints.
		if b.notifyKDE && b.has("dbus-send") {
			_, _ = b.run(ctx, "dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:")
		}
		b.notifyKDE = false
	}
}

const (
	gnome       = "gsettings"
	kde         = "kioslaverc"
	gnomeSchema = "org.gnome.system.proxy"
	missingKey  = "__MUSE_missing_kioslaverc_key_2c7894__"
)

var errDesktop = errors.New("unsupported desktop proxy or missing GNOME/KDE configuration tools")

func (b *desktopBackend) kdeVersion() (string, error) {
	for _, v := range []string{"6", "5"} {
		if b.has("kreadconfig"+v) && b.has("kwriteconfig"+v) {
			return v, nil
		}
	}
	return "", errDesktop
}

func (b *desktopBackend) store() (string, error) {
	// Merely finding gsettings (often installed on KDE) proves nothing.
	for _, name := range strings.Split(strings.ToUpper(b.desktop), ":") {
		switch name {
		case "KDE", "PLASMA":
			_, err := b.kdeVersion()
			return kde, err
		case "GNOME", "GNOME-CLASSIC", "UNITY":
			if b.has(gnome) {
				return gnome, nil
			}
		}
	}
	return "", errDesktop
}

func (b *desktopBackend) targets(p Proxy) ([]target, error) {
	store, err := b.store()
	if err != nil {
		return nil, err
	}
	var keys []target
	add := func(fields ...string) {
		for _, field := range fields {
			keys = append(keys, target{Service: store, Field: field})
		}
	}
	if p.Enabled {
		switch {
		case p.PAC != "":
			add(auto)
		case store == kde:
			add(web, secureWeb, socks, domains)
		default:
			add(web, "http.port", secureWeb, "https.port", socks, "socks.port", domains)
		}
	}
	add("mode") // activate only after all the data keys have verified
	return keys, nil
}

// A bypass list can already match at takeover. Require a leased manual
// route in the same store; Lease.set also checks each current route key.
func (b *desktopBackend) ownsRoute(store string, p Proxy, old []change) bool {
	for _, c := range old {
		if c.Target.Service != store || c.Target.Field == domains || c.Target.Field == auto {
			continue
		}
		if want, err := b.plan(c.Target, value{}, p); err == nil && c.owns(want) {
			return true
		}
	}
	return false
}

var gnomeFields = map[string]string{
	web: "http.host", secureWeb: "https.host", socks: "socks.host",
	"http.port": "http.port", "https.port": "https.port", "socks.port": "socks.port",
	domains: "ignore-hosts", auto: "autoconfig-url", "mode": "mode",
}
var kdeFields = map[string]string{
	web: "httpProxy", secureWeb: "httpsProxy", socks: "socksProxy",
	domains: "NoProxyFor", auto: "Proxy Config Script", "mode": "ProxyType",
}

// Preserve GVariant text verbatim. For KDE distinguish absent from present
// but empty, so releasing a lease can remove an override rather than blank it.
func (b *desktopBackend) access(k target, set *value) (value, error) {
	switch k.Service {
	case gnome:
		field := gnomeFields[k.Field]
		if field == "" {
			return value{}, errDesktop
		}
		schema := gnomeSchema
		if sub, key, ok := strings.Cut(field, "."); ok {
			schema += "." + sub
			field = key
		}
		if set != nil {
			_, err := b.run(b.ctx, gnome, "set", schema, field, set.Server)
			return value{}, err
		}
		out, err := b.run(b.ctx, gnome, "get", schema, field)
		if err == nil && out == "" {
			err = errors.New("empty gsettings response")
		}
		return value{Server: out}, err
	case kde:
		field := kdeFields[k.Field]
		if field == "" {
			return value{}, errDesktop
		}
		v, err := b.kdeVersion()
		if err != nil {
			return value{}, err
		}
		args := []string{"--file", kde, "--group", "Proxy Settings", "--key", field}
		if set == nil {
			out, err := b.run(b.ctx, "kreadconfig"+v, append(args, "--default", missingKey)...)
			if err == nil && out == missingKey {
				// A literal sentinel is a valid stored value too.
				other, err := b.run(b.ctx, "kreadconfig"+v, append(args, "--default", missingKey+"_")...)
				if other == missingKey+"_" {
					return value{Flags: 1}, err
				}
				if err != nil {
					return value{}, err
				}
				if other != out {
					return value{}, errExternalChange
				}
			}
			return value{Server: out}, err
		}
		if set.Flags == 1 {
			args = append(args, "--delete")
		} else {
			args = append(args, "--", set.Server)
		}
		b.notifyKDE = true
		_, err = b.run(b.ctx, "kwriteconfig"+v, args...)
		return value{}, err
	}
	return value{}, errDesktop
}

func (b *desktopBackend) read(k target) (value, error)  { return b.access(k, nil) }
func (b *desktopBackend) write(k target, v value) error { _, err := b.access(k, &v); return err }

// Match g_variant_print's choice of string delimiter for read-back.
func variantString(s string) string {
	if strings.Contains(s, "'") {
		return strconv.Quote(s)
	}
	quoted := strconv.Quote(s)
	return "'" + strings.ReplaceAll(quoted[1:len(quoted)-1], `\"`, `"`) + "'"
}

func (b *desktopBackend) plan(k target, _ value, p Proxy) (value, error) {
	var raw string
	switch k.Field {
	case "mode":
		i := 0
		if p.Enabled {
			i = 1
			if p.PAC != "" {
				i = 2
			}
		}
		raw = strconv.Itoa(i)
		if k.Service == gnome {
			raw = []string{"'none'", "'manual'", "'auto'"}[i]
		}
	case auto:
		raw = p.PAC
		if k.Service == gnome {
			raw = variantString(raw)
		}
	case web, secureWeb, socks:
		raw = variantString(p.Host)
		if k.Service == kde {
			scheme := "http"
			if k.Field == socks {
				scheme = "socks"
			}
			raw = fmt.Sprintf("%s://%s %d", scheme, p.Host, p.Port)
		}
	case "http.port", "https.port", "socks.port":
		raw = strconv.Itoa(p.Port)
	case domains:
		raw = strings.Join(p.Bypass, ",")
		if k.Service == gnome {
			var items []string
			for _, item := range p.Bypass {
				items = append(items, variantString(item))
			}
			raw = "[" + strings.Join(items, ", ") + "]"
			if len(items) == 0 {
				raw = "@as []"
			}
		}
	default:
		return value{}, errDesktop
	}
	return value{Server: raw}, nil
}

func (b *desktopBackend) get() (Proxy, error) {
	defer b.beginOperation(context.Background())()
	store, err := b.store()
	if err != nil {
		return Proxy{}, err
	}
	read := func(field string) (string, error) {
		v, err := b.read(target{Service: store, Field: field})
		s := v.Server
		if store == gnome && err == nil && !strings.HasSuffix(field, ".port") {
			if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
				s = `"` + strings.ReplaceAll(s[1:len(s)-1], `"`, `\"`) + `"`
			}
			return strconv.Unquote(s)
		}
		if v.Flags == 1 && field == "mode" {
			s = "0"
		}
		return s, err
	}
	mode, err := read("mode")
	if err != nil {
		return Proxy{}, err
	}
	switch mode {
	case "none", "0":
		return Proxy{}, nil
	case "auto", "2":
		url, err := read(auto)
		if err != nil {
			return Proxy{}, err
		}
		if url != "" {
			return Proxy{Enabled: true, PAC: url}, nil
		}
	case "manual", "1":
		host, err := read(web)
		if err != nil {
			return Proxy{}, err
		}
		var port string
		if store == gnome {
			port, err = read("http.port")
			if err != nil {
				return Proxy{}, err
			}
		} else {
			host, port, _ = strings.Cut(strings.TrimPrefix(host, "http://"), " ")
		}
		n, err := strconv.Atoi(port)
		if err == nil && n > 0 && n <= 65535 && host != "" {
			return Proxy{Enabled: true, Host: host, Port: n}, nil
		}
	}
	return Proxy{}, errors.New("unknown or invalid desktop proxy settings")
}

// Legacy Set has no durable lease, but must still verify every write.
func (b *desktopBackend) apply(p Proxy) error {
	defer b.beginOperation(context.Background())()
	keys, err := b.targets(p)
	if err != nil {
		return err
	}
	l := Lease{os: b}
	for _, k := range keys {
		want, err := b.plan(k, value{}, p)
		if err != nil {
			return err
		}
		if err := l.writeVerified(k, want); err != nil {
			return err
		}
	}
	return nil
}
