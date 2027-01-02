//go:build linux

package netlease

import (
	"context"
	"errors"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinkDNSWritesAreFenced(t *testing.T) {
	servers := []resolvedServer{{unix.AF_INET, []byte{198, 18, 0, 2}}}
	want := resolvedSettings{Servers: servers, Domains: []resolvedDomain{{".", true}}, DefaultRoute: true}
	dev := Device{"tun0", 42}
	for _, tc := range []struct {
		name       string
		successful bool
		writes     int
	}{
		{"new", true, 3}, {"unchanged", true, 0}, {"existing resolver", false, 0}, {"existing domain", false, 0}, {"unreadable", false, 0}, {"stale before", false, 0}, {"replaced during", false, 1}, {"unknown write", false, 2}, {"cancelled", false, 1}, {"readback lost", false, 3}, {"changed after", false, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var commands []string
			index := func(name string) (int, error) {
				if name != dev.Name {
					t.Fatal("wrong device")
				}
				if tc.name == "stale before" || tc.name == "replaced during" && len(commands) > 0 {
					return 43, nil
				}
				return 42, nil
			}
			read := func() (resolvedSettings, error) {
				switch tc.name {
				case "existing resolver":
					return resolvedSettings{Servers: servers}, nil
				case "existing domain":
					return resolvedSettings{Domains: []resolvedDomain{{"corp", false}}}, nil
				case "unchanged":
					return want, nil
				case "unreadable":
					return resolvedSettings{}, errors.New("no response")
				}
				if len(commands) == 0 || tc.name == "changed after" {
					return resolvedSettings{}, nil
				}
				if tc.name == "readback lost" {
					return resolvedSettings{}, context.DeadlineExceeded
				}
				return want, nil
			}
			write := func(method string, _ any) error {
				commands = append(commands, method)
				if tc.name == "cancelled" {
					cancel()
				}
				if tc.name == "unknown write" && len(commands) == 2 {
					return context.DeadlineExceeded
				}
				return nil
			}
			err := applyLinkDNS(ctx, dev, servers, index, read, write)
			if (err == nil) != tc.successful || !slices.Equal(commands, []string{"SetDNS", "SetDefaultRoute", "SetDomains"}[:tc.writes]) {
				t.Fatalf("commands=%v err=%v", commands, err)
			}
		})
	}
}
