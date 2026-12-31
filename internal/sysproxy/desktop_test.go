package sysproxy

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
)

// Model the two CLIs, not the backend interface. No desktop subprocesses.
func fakeDesktop(t *testing.T, desktop string) (*Lease, *desktopBackend, map[string]string) {
	t.Helper()
	l, _ := fakeLease(t)
	data := map[string]string{"ProxyType": "0", "httpProxy": "", "NoProxyFor": missingKey, "Proxy Config Script": "https://office/pac"}
	if desktop == "GNOME" {
		data = map[string]string{"mode": "'none'", "autoconfig-url": "'https://office/pac'", "ignore-hosts": "['office', 'localhost']"}
		for _, scheme := range []string{"http", "https", "socks"} {
			data[scheme+".host"] = "'" + scheme + ".office'"
			data[scheme+".port"] = "8080"
		}
	}
	b := &desktopBackend{desktop: desktop, has: func(tool string) bool { return tool != "dbus-send" }}
	b.run = func(ctx context.Context, tool string, a ...string) (string, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded operation")
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if tool == "gsettings" {
			if desktop != "GNOME" {
				t.Fatal("wrong desktop")
			}
			key := strings.TrimPrefix(a[1]+"."+a[2], "org.gnome.system.proxy.")
			if a[0] == "get" {
				return data[key], nil
			}
			data[key] = a[3]
			return "", nil
		}
		if desktop != "KDE" || strings.Join(a[:5], " ") != "--file kioslaverc --group Proxy Settings --key" {
			t.Fatal(tool, a)
		}
		key := a[5]
		switch tool {
		case "kreadconfig6":
			if v, ok := data[key]; ok {
				return v, nil
			}
			return a[7], nil
		case "kwriteconfig6":
			if a[6] == "--delete" {
				delete(data, key)
			} else {
				data[key] = a[7]
			}
		default:
			t.Fatal(tool)
		}
		return "", nil
	}
	l.os = b
	return l, b, data
}

func TestDesktopLease(t *testing.T) {
	for _, desktop := range []string{"GNOME", "KDE"} {
		t.Run(desktop, func(t *testing.T) {
			l, b, data := fakeDesktop(t, desktop)
			original := maps.Clone(data)
			p := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897, Bypass: []string{"office", "localhost"}}
			if err := l.UpdateBypass(p, nil); !errors.Is(err, errExternalChange) {
				t.Fatal(err)
			}
			if err := l.Set(p); err != nil {
				t.Fatal(err)
			}
			if got, err := b.get(); err != nil || !p.Matches(got) {
				t.Fatal(got, err)
			}
			if err := l.UpdateBypass(p, nil); err != nil {
				t.Fatal(err)
			}
			if desktop == "GNOME" && data["ignore-hosts"] != "@as []" {
				t.Fatal(data)
			}
			pac := Proxy{Enabled: true, PAC: "http://localhost/pac?key=a'b"}
			if err := l.Set(pac); err != nil {
				t.Fatal(err)
			}
			if got, err := b.get(); err != nil || !pac.Matches(got) {
				t.Fatal(got, err)
			}
			reopened := &Lease{path: l.path, sealer: l.sealer, os: b}
			if err := reopened.Set(Proxy{}); err != nil || !maps.Equal(data, original) {
				t.Fatal(err, data)
			}
		})
	}
}

func TestDesktopOwnershipAndReadback(t *testing.T) {
	for _, desktop := range []string{"GNOME", "KDE"} {
		t.Run(desktop, func(t *testing.T) {
			l, b, data := fakeDesktop(t, desktop)
			original := maps.Clone(data)
			p := Proxy{Enabled: true, Host: "localhost", Port: 7897}
			run := b.run
			writes := 0
			b.run = func(ctx context.Context, tool string, a ...string) (string, error) {
				if a[0] == "set" || tool == "kwriteconfig6" {
					writes++
					if writes == 2 {
						return "", nil
					}
				}
				return run(ctx, tool, a...)
			}
			if err := l.Set(p); err == nil || !maps.Equal(data, original) {
				t.Fatal("unverified or partial write", err, data)
			}
			if err := l.Set(p); err != nil {
				t.Fatal(err)
			}
			key, v := "NoProxyFor", "external"
			if desktop == "GNOME" {
				key, v = "ignore-hosts", "['external']"
			}
			data[key], original[key] = v, v
			if err := l.UpdateBypass(p, []string{"ours"}); !errors.Is(err, errExternalChange) {
				t.Fatal(err)
			}
			b.run = func(context.Context, string, ...string) (string, error) { return "", context.DeadlineExceeded }
			if err := l.Set(Proxy{}); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
			b.run = run
			if err := l.Set(Proxy{}); err != nil || !maps.Equal(data, original) {
				t.Fatal(err, data)
			}
		})
	}
}

func TestDesktopTimeoutAfterWriteGetsFreshRollbackBudget(t *testing.T) {
	l, b, data := fakeDesktop(t, "GNOME")
	original := maps.Clone(data)
	run := b.run
	var expired context.Context
	b.run = func(ctx context.Context, tool string, args ...string) (string, error) {
		if ctx == expired {
			return "", context.DeadlineExceeded
		}
		out, err := run(ctx, tool, args...)
		if expired == nil && args[0] == "set" {
			expired = ctx
			return "", context.DeadlineExceeded
		}
		return out, err
	}
	err := l.Set(Proxy{Enabled: true, PAC: "http://localhost/pac"})
	if !errors.Is(err, context.DeadlineExceeded) || !maps.Equal(data, original) {
		t.Fatal(err, data)
	}
}

func TestDesktopUnsupported(t *testing.T) {
	for _, desktop := range []string{"", "XFCE", "KDE", "GNOME"} {
		b := &desktopBackend{desktop: desktop, has: func(tool string) bool { return tool == "kwriteconfig6" || (desktop != "GNOME" && tool == "gsettings") }}
		for _, p := range []Proxy{{}, {Enabled: true, Host: "localhost", Port: 7897}, {Enabled: true, PAC: "http://localhost/pac"}} {
			if err := b.apply(p); !errors.Is(err, errDesktop) {
				t.Fatal(desktop, p, err)
			}
		}
		if _, err := b.get(); !errors.Is(err, errDesktop) {
			t.Fatal(desktop, err)
		}
	}
}
