package sysproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultBypass is what skips the proxy on macOS.
var DefaultBypass = []string{
	"127.0.0.1", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "localhost", "*.local", "*.crashlytics.com", "<local>",
}

const networksetup = "/usr/sbin/networksetup"

func nativeBackend() backend {
	// Bound the whole multi-service operation, not just a single command.
	// Lease serializes operations, so its current context is not shared.
	b := &networkBackend{}
	b.begin = func(parent context.Context) func() {
		ctx, cancel := context.WithTimeout(parent, 8*time.Second)
		b.run = func(args ...string) (string, error) { return networkCommand(ctx, args...) }
		b.services = func() ([]string, error) { return services(ctx) }
		var query setupQuery = func(input string) (string, error) {
			lookup, stop := context.WithTimeout(ctx, time.Second)
			defer stop()
			cmd := exec.CommandContext(lookup, "/usr/sbin/scutil")
			cmd.Stdin = strings.NewReader(input)
			cmd.WaitDelay = 300 * time.Millisecond
			out, err := cmd.CombinedOutput()
			if err != nil {
				return "", fmt.Errorf("scutil service lookup: %w", err)
			}
			return string(out), nil
		}
		b.identities = sync.OnceValues(func() (serviceNames, error) { return setupServices(query) })
		b.confirm = query.confirm
		return cancel
	}
	return b
}

func networkCommand(parent context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, networksetup, args...)
	cmd.WaitDelay = 300 * time.Millisecond
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return "", fmt.Errorf("networksetup %s: %w", args[0], ctx.Err())
	}
	if err != nil || bytes.Contains(out, []byte("** Error:")) {
		if bytes.Contains(out, []byte("is not a recognized network service")) {
			return "", errRemovedService
		}
		// Do not put raw proxy URLs or credentials in logs or notifications.
		if bytes.Contains(out, []byte("requires admin")) || bytes.Contains(out, []byte("privileges")) {
			return "", errors.New("macOS refused to change the proxy; an administrator may need to allow it")
		}
		return "", fmt.Errorf("networksetup %s failed", args[0])
	}
	return string(out), nil
}

// services lists the enabled network services (Wi-Fi, Ethernet, ...).
func services(ctx context.Context) ([]string, error) {
	out, err := networkCommand(ctx, "-listallnetworkservices")
	if err != nil {
		return nil, fmt.Errorf("networksetup: %w", err)
	}
	var list []string
	sc := bufio.NewScanner(strings.NewReader(out))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first { // "An asterisk (*) denotes that a network service is disabled."
			first = false
			continue
		}
		if line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		list = append(list, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("no network service is enabled")
	}
	return list, nil
}

// forEach runs fn for every service at once and joins their errors.
func forEach(fn func(svc string) error) error {
	list, err := services(context.Background())
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	errs := make([]error, len(list))
	for i, svc := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(svc); err != nil {
				errs[i] = fmt.Errorf("%s: %w", svc, err)
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

func run(args ...string) error {
	_, err := networkCommand(context.Background(), args...)
	return err
}

func setManual(p Proxy) error {
	port := strconv.Itoa(p.Port)
	return forEach(func(svc string) error {
		steps := [][]string{
			{"-setautoproxystate", svc, "off"},
			{"-setwebproxy", svc, p.Host, port},
			{"-setsecurewebproxy", svc, p.Host, port},
			{"-setsocksfirewallproxy", svc, p.Host, port},
			append([]string{"-setproxybypassdomains", svc}, bypassOrEmpty(p.Bypass)...),
		}
		for _, s := range steps {
			if err := run(s...); err != nil {
				return err
			}
		}
		return nil
	})
}

func bypassOrEmpty(b []string) []string {
	if len(b) == 0 {
		return []string{"Empty"}
	}
	return b
}

func setPAC(url string) error {
	return forEach(func(svc string) error {
		for _, s := range [][]string{
			{"-setwebproxystate", svc, "off"},
			{"-setsecurewebproxystate", svc, "off"},
			{"-setsocksfirewallproxystate", svc, "off"},
			{"-setautoproxyurl", svc, url},
			{"-setautoproxystate", svc, "on"},
		} {
			if err := run(s...); err != nil {
				return err
			}
		}
		return nil
	})
}

func setDirect() error {
	return forEach(func(svc string) error {
		for _, s := range [][]string{
			{"-setwebproxystate", svc, "off"},
			{"-setsecurewebproxystate", svc, "off"},
			{"-setsocksfirewallproxystate", svc, "off"},
			{"-setautoproxystate", svc, "off"},
		} {
			if err := run(s...); err != nil {
				return err
			}
		}
		return nil
	})
}

// get reads the proxy the system uses now, with scutil, which reports the
// settings of the primary service.
func get() (Proxy, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return Proxy{}, err
	}
	kv := map[string]string{}
	var exceptions []string
	inExceptions := false
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "ExceptionsList") {
			inExceptions = true
			continue
		}
		if inExceptions {
			if line == "}" {
				inExceptions = false
				continue
			}
			if _, v, ok := strings.Cut(line, " : "); ok {
				exceptions = append(exceptions, v)
			}
			continue
		}
		if k, v, ok := strings.Cut(line, " : "); ok {
			kv[k] = v
		}
	}
	p := Proxy{Bypass: exceptions}
	if kv["ProxyAutoConfigEnable"] == "1" {
		p.Enabled, p.PAC = true, kv["ProxyAutoConfigURLString"]
		return p, nil
	}
	if kv["HTTPEnable"] == "1" {
		p.Enabled, p.Host = true, kv["HTTPProxy"]
		p.Port, _ = strconv.Atoi(kv["HTTPPort"])
	} else if kv["SOCKSEnable"] == "1" {
		p.Enabled, p.Host = true, kv["SOCKSProxy"]
		p.Port, _ = strconv.Atoi(kv["SOCKSPort"])
	}
	return p, nil
}
