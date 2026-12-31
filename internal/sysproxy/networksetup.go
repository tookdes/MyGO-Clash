package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Keep the command boundary injectable: parser, failure and multi-service
// rollback tests must not touch any real interface (including on macOS).
type networkBackend struct {
	begin      func(context.Context) func()
	services   func() ([]string, error)
	identities func() (serviceNames, error)
	confirm    func(target) error
	run        func(...string) (string, error)
}

// Bound the number of networksetup processes even on machines with many
// virtual interfaces. Keep each service's fields ordered. Workers only own
// their result slots; the caller commits the journal after all workers join.
const networkWorkers = 5

func (b *networkBackend) forServices(keys []target, stopOnError bool, fn func(int) error) []error {
	groups := make(map[string][]int)
	var names []string
	for i, key := range keys {
		if groups[key.Service] == nil {
			names = append(names, key.Service)
		}
		groups[key.Service] = append(groups[key.Service], i)
	}
	errs := make([]error, len(keys))
	var failed atomic.Bool
	var wg sync.WaitGroup
	jobs := make(chan string, len(names))
	for _, name := range names {
		jobs <- name
	}
	close(jobs)
	for range min(networkWorkers, len(names)) {
		wg.Go(func() {
			for name := range jobs {
				for _, i := range groups[name] {
					if stopOnError && failed.Load() {
						return
					}
					if errs[i] = fn(i); errs[i] != nil {
						failed.Store(true)
					}
				}
			}
		})
	}
	wg.Wait()
	return errs
}

var errRemovedService = errors.New("macOS network service no longer exists")

const (
	web       = "webproxy"
	secureWeb = "securewebproxy"
	socks     = "socksfirewallproxy"
	auto      = "autoproxyurl"
	domains   = "proxybypassdomains"
)

func (b networkBackend) targets(p Proxy) ([]target, error) {
	svcs, err := b.services()
	if err != nil {
		return nil, err
	}
	var keys []target
	for i, svc := range svcs {
		unique := true
		for j, other := range svcs {
			if i != j && strings.EqualFold(svc, other) {
				unique = false
				break
			}
		}
		if !unique || svc == "" {
			continue
		}
		key, err := b.resolve(target{Service: svc})
		if err != nil {
			continue // conflicting Setup names are not safe even by name
		}
		for _, field := range []string{web, secureWeb, socks, auto, domains} {
			if field == domains && p.PAC != "" {
				continue
			}
			key.Field = field
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, errServiceIdentity
	}
	return keys, nil
}

func (b networkBackend) read(k target) (value, error) {
	out, err := b.run("-get"+k.Field, k.Service)
	if err != nil {
		return value{}, err
	}
	return parseNetworkValue(k.Field, out)
}

// networksetup cannot round-trip credentials. Refuse takeover before any
// write rather than silently replacing a password-protected corporate proxy.
func parseNetworkValue(field, out string) (value, error) {
	out = strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n"))
	if field == domains {
		if strings.HasPrefix(out, "There aren't any bypass domains set on ") {
			out = ""
		}
		return value{Bypass: out}, nil
	}
	kv := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		key, s, ok := strings.Cut(line, ":")
		if ok {
			kv[strings.TrimSpace(key)] = strings.TrimSpace(s)
		}
	}
	invalid := fmt.Errorf("cannot read macOS %s settings", field)
	if field != auto {
		switch kv["Authenticated Proxy Enabled"] {
		case "0", "No":
		case "1", "Yes":
			return value{}, errors.New("cannot safely replace an authenticated macOS proxy")
		default:
			return value{}, invalid
		}
	}
	// Disabled protocol endpoints are not effective. networksetup offers an
	// off switch, but no reliable way to erase the cached endpoint itself.
	switch kv["Enabled"] {
	case "No":
		return value{}, nil
	case "Yes":
	default:
		return value{}, invalid
	}
	if field == auto {
		url := kv["URL"]
		if url == "" || url == "(null)" {
			return value{}, invalid
		}
		return value{PAC: url}, nil
	}
	port, err := strconv.Atoi(kv["Port"])
	if err != nil || port < 1 || port > 65535 || kv["Server"] == "" {
		return value{}, invalid
	}
	return value{Server: kv["Server"], Port: port}, nil
}

func (networkBackend) plan(k target, _ value, p Proxy) (value, error) {
	if k.Field == domains {
		return value{Bypass: strings.Join(p.Bypass, "\n")}, nil
	}
	if k.Field == auto {
		return value{PAC: p.PAC}, nil
	}
	if p.PAC != "" {
		return value{}, nil
	}
	return value{Server: p.Host, Port: p.Port}, nil
}

func (b networkBackend) write(k target, v value) error {
	set := func(args ...string) error {
		if k.ServiceID != "" && b.confirm != nil {
			if err := b.confirm(k); err != nil {
				return err
			}
		}
		_, err := b.run(args...)
		return err
	}
	var args []string
	switch k.Field {
	case domains:
		list := []string{"Empty"}
		if v.Bypass != "" {
			list = strings.Split(v.Bypass, "\n")
		}
		args = append([]string{"-setproxybypassdomains", k.Service}, list...)
	case auto:
		if v.PAC == "" {
			args = []string{"-setautoproxystate", k.Service, "off"}
		} else {
			if err := set("-setautoproxyurl", k.Service, v.PAC); err != nil {
				return err
			}
			args = []string{"-setautoproxystate", k.Service, "on"}
		}
	case web, secureWeb, socks:
		if v.Server == "" {
			args = []string{"-set" + k.Field + "state", k.Service, "off"}
		} else {
			args = []string{"-set" + k.Field, k.Service, v.Server, strconv.Itoa(v.Port)}
		}
	default:
		return errors.New("invalid macOS proxy field")
	}
	return set(args...)
}
