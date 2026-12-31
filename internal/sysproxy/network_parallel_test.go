package sysproxy

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNetworkServiceWorkers(t *testing.T) {
	var keys []target
	for _, field := range []string{web, auto} {
		for i := range networkWorkers + 2 {
			keys = append(keys, target{Service: fmt.Sprint(i), Field: field})
		}
	}
	var active, entered atomic.Int32
	var seen sync.Map
	ready := make(chan struct{})
	errs := new(networkBackend).forServices(keys, false, func(i int) error {
		if active.Add(1) > networkWorkers {
			t.Error("worker limit exceeded")
		}
		defer active.Add(-1)
		k := keys[i]
		if k.Field == web {
			if entered.Add(1) == networkWorkers {
				close(ready)
			}
			select {
			case <-ready:
			case <-time.After(2 * time.Second):
				return errors.New("independent services did not overlap")
			}
			seen.Store(k.Service, true)
		} else if _, ok := seen.LoadAndDelete(k.Service); !ok {
			return errors.New("service fields reordered")
		}
		return nil
	})
	if err := errors.Join(errs...); err != nil || active.Load() != 0 || entered.Load() != networkWorkers+2 {
		t.Fatal(err, active.Load(), entered.Load())
	}
}

func TestNetworkLeaseParallelRollbackAndRetry(t *testing.T) {
	l, _ := fakeLease(t)
	names := []string{"A", "B", "C", "D", "E"}
	ids := serviceNames{}
	for _, name := range names {
		ids[name+"-id"] = name
	}
	var mu sync.Mutex
	current := map[string]string{}
	failure := errors.New("failed after setter took effect")
	failSet, restoring := true, false
	var confirmed string
	var reads int
	var firstReads atomic.Int32
	allReading := make(chan struct{})
	b := &networkBackend{
		services:   func() ([]string, error) { return names, nil },
		identities: func() (serviceNames, error) { return ids, nil },
		confirm: func(k target) error {
			if ids[k.ServiceID] != k.Service {
				t.Error("wrong identity", k)
			}
			if restoring && k.Service == "B" {
				return errServiceIdentity
			}
			mu.Lock()
			defer mu.Unlock()
			if current[k.Service] != "external" {
				confirmed = k.Service
			}
			return nil
		},
		run: func(args ...string) (string, error) {
			cmd, name := args[0], args[1]
			if restoring && cmd == "-getautoproxyurl" {
				if firstReads.Add(1) == int32(len(names)) {
					close(allReading)
				}
				select {
				case <-allReading:
				case <-time.After(2 * time.Second):
					return "", errors.New("serial restore")
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if strings.HasPrefix(cmd, "-set") {
				if confirmed != name {
					t.Error("missing fresh binding", args)
				}
				confirmed = ""
			}
			switch cmd {
			case "-getautoproxyurl":
				if restoring && name == "C" {
					reads++
					if reads == 2 {
						current[name] = "external"
					}
				}
				if current[name] == "" {
					return "Enabled: No", nil
				}
				return "Enabled: Yes\nURL: " + current[name], nil
			case "-setautoproxyurl":
				current[name] = args[2]
				if failSet && name == "B" {
					return "", failure
				}
			case "-setautoproxystate":
				if args[2] == "off" {
					delete(current, name)
				}
			case "-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy":
				return "Enabled: No\nAuthenticated Proxy Enabled: 0", nil
			default:
				t.Error(args)
			}
			return "", nil
		},
	}
	l.os = b
	p := Proxy{Enabled: true, PAC: "http://localhost/pac"}
	if err := l.Set(p); !errors.Is(err, failure) || len(current) != 0 {
		t.Fatal(err, current)
	}
	failSet = false
	if err := l.Set(p); err != nil || len(current) != len(names) {
		t.Fatal(err, current)
	}
	restoring = true
	if err := l.Set(Proxy{}); !errors.Is(err, errServiceIdentity) || !errors.Is(err, errExternalChange) {
		t.Fatal(err)
	}
	pending, err := l.load()
	if err != nil || len(pending) != 2 || pending[0].Target.Service != "B" || pending[1].Target.Service != "C" {
		t.Fatal(err, pending)
	}
	restoring = false
	reopened := &Lease{path: l.path, sealer: l.sealer, os: b}
	if err := reopened.Set(Proxy{}); err != nil || len(current) != 1 || current["C"] != "external" {
		t.Fatal(err, current)
	}
}
