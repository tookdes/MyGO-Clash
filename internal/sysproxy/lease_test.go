package sysproxy

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

type fakeOS struct {
	keys     []target
	current  map[target]value
	writes   int
	failAt   int
	failRead bool
	noEffect bool
}

func (b *fakeOS) targets(Proxy) ([]target, error) { return b.keys, nil }
func (b *fakeOS) read(k target) (value, error) {
	if b.failRead {
		return value{}, errors.New("read denied")
	}
	return b.current[k], nil
}
func (b *fakeOS) plan(_ target, _ value, p Proxy) (value, error) {
	if p.PAC != "" {
		return value{PAC: p.PAC}, nil
	}
	return value{Server: p.Server()}, nil
}
func (b *fakeOS) write(k target, v value) error {
	b.writes++
	if !b.noEffect {
		b.current[k] = v
	}
	if b.writes == b.failAt {
		return errors.New("failed after write")
	}
	return nil
}
func fakeLease(t *testing.T) (*Lease, *fakeOS) {
	t.Helper()
	s, err := secure.NewSealer(secure.RandomBytes(32), nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeOS{keys: []target{{Service: "Wi-Fi", Field: web}, {Service: "Ethernet", Field: web}}, current: map[target]value{}}
	return &Lease{path: filepath.Join(t.TempDir(), "owned.bin"), sealer: s, os: b}, b
}

func TestLeaseReopenModeSwitchAndExternalEdit(t *testing.T) {
	l, b := fakeLease(t)
	corp := value{Flags: 15, Server: "http=proxy.corp:123;https=other:888", PAC: "https://sensitive.example/key", Bypass: "*.intranet"}
	b.current[b.keys[0]] = corp
	if err := l.Set(Proxy{}); err != nil || b.writes != 0 {
		t.Fatal("unowned proxy touched", err)
	}
	if err := l.Set(Proxy{Enabled: true, Host: "localhost", Port: 7897}); err != nil {
		t.Fatal(err)
	}
	if err := l.Set(Proxy{Enabled: true, PAC: "http://127.0.0.1:33331/commands/pac"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(l.path)
	if err != nil || !secure.IsSealed(raw) || bytes.Contains(raw, []byte("sensitive")) {
		t.Fatal("unprotected backup", err)
	}
	other := value{Server: "127.0.0.1:7897", Bypass: "new"}
	b.current[b.keys[1]] = other
	reopened := &Lease{path: l.path, sealer: l.sealer, os: b}
	if err := reopened.Set(Proxy{}); err != nil {
		t.Fatal(err)
	}
	if b.current[b.keys[0]] != corp || b.current[b.keys[1]] != other || b.writes != 5 {
		t.Fatal(b)
	}
	if err := reopened.Set(Proxy{}); err != nil || b.writes != 5 {
		t.Fatal("double restoration", err)
	}
	if _, err := os.Stat(l.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("backup not retired")
	}
}

func TestLeaseProtectsBeforeWritingAndRetries(t *testing.T) {
	p := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}
	for _, tc := range []string{"unreadable", "unwritable", "bad backup", "partial", "no effect", "restore retry", "prior after crash"} {
		t.Run(tc, func(t *testing.T) {
			l, b := fakeLease(t)
			k := b.keys[0]
			switch tc {
			case "unreadable":
				b.failRead = true
			case "unwritable":
				if err := os.WriteFile(l.path, []byte("file"), 0600); err != nil {
					t.Fatal(err)
				}
				l.path = filepath.Join(l.path, "child")
			case "bad backup":
				if err := os.WriteFile(l.path, []byte("bad"), 0600); err != nil {
					t.Fatal(err)
				}
			case "partial":
				b.failAt = 2
			case "no effect":
				b.noEffect = true
			case "restore retry":
				if err := l.Set(p); err != nil {
					t.Fatal(err)
				}
				b.failRead = true
				if err := l.Set(Proxy{}); err == nil {
					t.Fatal("read error ignored")
				}
				b.failRead = false
				if err := l.Set(Proxy{}); err != nil || b.current[k] != (value{}) {
					t.Fatal(err, b)
				}
				return
			case "prior after crash":
				prior := value{Server: "old"}
				b.current[k] = prior
				if err := l.save([]change{{Target: k, Written: value{Server: "next"}, Prior: &prior}}); err != nil {
					t.Fatal(err)
				}
				if err := l.Set(Proxy{}); err != nil || b.current[k] != (value{}) {
					t.Fatal(err, b)
				}
				return
			}
			if err := l.Set(p); err == nil {
				t.Fatal("false success")
			}
			if tc != "partial" && tc != "no effect" && b.writes != 0 {
				t.Fatal("wrote without snapshot")
			}
			for _, v := range b.current {
				if v != (value{}) {
					t.Fatal("partial state left behind", b)
				}
			}
		})
	}
}

type partialLAN struct {
	*fakeOS
	want, observed value
	afterWrite     error
}

func (b *partialLAN) plan(target, value, Proxy) (value, error) { return b.want, nil }
func (b *partialLAN) write(k target, v value) error {
	if v == b.want {
		b.current[k] = b.observed
		return b.afterWrite
	}
	return b.fakeOS.write(k, v)
}

func TestLeasePartialLANWriteMustNotLoseOwnership(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		original, want, observed value
	}{
		{"inactive PAC", value{Flags: 5, PAC: "http://corp/pac"}, value{Flags: 3, Server: "127.0.0.1:7897"}, value{Flags: 3, Server: "127.0.0.1:7897", PAC: "http://corp/pac"}},
		{"inactive server", value{Flags: 3, Server: "corp:8080"}, value{Flags: 5, PAC: "http://localhost/pac"}, value{Flags: 5, PAC: "http://localhost/pac", Server: "corp:8080"}},
	} {
		for _, writeErr := range []error{nil, errors.New("interrupted")} {
			t.Run(tc.name, func(t *testing.T) {
				l, b := fakeLease(t)
				k := target{Field: "LAN"}
				b.keys = []target{k}
				b.current[k] = tc.original
				l.os = &partialLAN{b, tc.want, tc.observed, writeErr}
				if err := l.Set(Proxy{Enabled: true}); err == nil {
					t.Fatal("partial result was accepted")
				}
				if b.current[k] != tc.original {
					t.Fatalf("rollback abandoned a local endpoint: %+v", b.current[k])
				}
				// Also cover an inactive-field edit after a successful switch.
				b.current[k] = tc.observed
				c := change{Target: k, Written: tc.want, Original: tc.original}
				if err := l.restore([]change{c}); err != nil || b.current[k] != tc.original {
					t.Fatal("lost route on release", err, b.current[k])
				}
				external := tc.observed
				external.Flags = 7 // both endpoints now enabled by someone else
				if _, owned := c.restoreValue(external); owned {
					t.Fatal("claimed an external routing change")
				}
			})
		}
	}
}

func TestLeaseExternalAutoDetectAndNormalizedBypass(t *testing.T) {
	l, b := fakeLease(t)
	k := target{Field: "LAN"}
	written := value{Flags: 3, Server: "127.0.0.1:7897", Bypass: "x"}
	original := value{Flags: 1, Bypass: "original"}
	b.current[k] = value{Flags: 11, Server: written.Server, Bypass: "x"}
	if err := l.restore([]change{{Target: k, Original: original, Written: written}}); err != nil || b.current[k] != (value{Flags: 9, Bypass: "original"}) {
		t.Fatal(err, b.current[k])
	}
	b.current[k] = value{Flags: 3, Server: written.Server, Bypass: "X"}
	if err := l.undo(k, written, original); err != nil || b.current[k].Server != "" || b.current[k].Bypass != "X" {
		t.Fatal(err, b.current[k])
	}
}

func TestLeasePreservesNewBypassAcrossGuardRepair(t *testing.T) {
	l, b := fakeLease(t)
	k := target{Field: "LAN"}
	b.keys = []target{k}
	b.current[k] = value{Server: "original", Bypass: "old"}
	p := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}
	if err := l.Set(p); err != nil {
		t.Fatal(err)
	}
	v := b.current[k]
	v.Bypass = "external"
	b.current[k] = v
	if err := l.Set(p); err != nil {
		t.Fatal(err)
	}
	if err := l.Set(Proxy{}); err != nil || b.current[k] != (value{Server: "original", Bypass: "external"}) {
		t.Fatal(err, b.current[k])
	}
}

func TestLeaseMissingLegacyServiceStaysPending(t *testing.T) {
	l, _ := fakeLease(t)
	l.os = &networkBackend{run: func(args ...string) (string, error) {
		if args[1] == "removed" {
			return "", errRemovedService
		}
		return "", errors.New("timeout")
	}}
	if err := l.restore([]change{{Target: target{Service: "removed", Field: web}}, {Target: target{Service: "busy", Field: web}}}); !errors.Is(err, errRemovedService) {
		t.Fatal("missing service ignored", err)
	}
	got, err := l.load()
	if err != nil || len(got) != 2 || got[0].Target.Service != "removed" || got[1].Target.Service != "busy" {
		t.Fatal(got, err)
	}
}

func TestNetworkSetupValues(t *testing.T) {
	for _, test := range []struct {
		field, out string
		want       value
		bad        bool
	}{
		{web, "Enabled: Yes\nServer: ::1\nPort: 7897\nAuthenticated Proxy Enabled: 0", value{Server: "::1", Port: 7897}, false},
		{secureWeb, "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0", value{}, false},
		{socks, "Enabled: Yes\nServer: a\nPort: 8\nAuthenticated Proxy Enabled: 1", value{}, true},
		{auto, "URL: https://pac.example/a:b\nEnabled: Yes", value{PAC: "https://pac.example/a:b"}, false},
		{auto, "URL: (null)\nEnabled: No", value{}, false},
		{domains, "There aren't any bypass domains set on Wi-Fi.", value{}, false},
		{domains, "a\r\nb\n", value{Bypass: "a\nb"}, false},
		{web, "unrecognized", value{}, true},
	} {
		v, err := parseNetworkValue(test.field, test.out)
		if v != test.want || (err != nil) != test.bad {
			t.Errorf("%s: %+v %v", test.field, v, err)
		}
	}
}
