//go:build linux

package netlease

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	tun "github.com/metacubex/sing-tun"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

const ServiceRevision = 15

// Use the root-only /run service directory, not a configuration/provider
// directory. Its lifetime matches the kernel policy database across service
// restarts. A flock on the directory itself survives socket replacement and
// is released by the kernel on SIGKILL. No PID or timestamp guessing.
func acquire(dir string) (*os.File, lease, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, lease{}, err
	}
	f := os.NewFile(uintptr(fd), dir)
	fail := func(err error) (*os.File, lease, error) { f.Close(); return nil, lease{}, err }
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fail(err)
	}
	if st.Uid != 0 || st.Mode&0077 != 0 {
		return fail(errors.New("netlease: not a private service directory"))
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(fmt.Errorf("netlease: active owner or lock failure: %w", err))
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return fail(err)
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return fail(err)
	}
	return f, lease{path: filepath.Join(dir, "net-lease.json"), scope: strings.TrimSpace(string(boot)) + "/" + ns}, nil
}

func recoverRules(l lease) error {
	if _, err := os.Lstat(l.path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	c, err := openSocket()
	if err != nil {
		return err
	}
	defer c.Close()
	l.kernel = c
	return l.sweep()
}

// Sweep is used only by the service after Wait, before new launches and on
// startup/uninstall. A live listener keeps the same lock until its own Close.
func Sweep(dir string) error {
	f, l, err := acquire(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// The run directory may already be absent during uninstall.
			if _, statErr := os.Lstat(dir); errors.Is(statErr, os.ErrNotExist) {
				return nil
			}
		}
		return err
	}
	defer f.Close()
	return recoverRules(l)
}

// Bind runs once in the child before accepting IPC. Auto-redirect always
// needs kernel ownership, including in an elevated standalone process.
// Only service children have a protected directory for policy-rule recovery.
func Bind(dir string) {
	tun.ManageRedirect = openRedirect
	if dir == "" {
		return
	}
	tun.ManageRules = func(input []*netlink.Rule) (func() error, error) {
		if len(input) == 0 {
			return nil, nil
		}
		f, l, err := acquire(dir)
		if err != nil {
			return nil, err
		}
		if err := recoverRules(l); err != nil {
			f.Close()
			return nil, err
		}
		if err := installRules(l, input); err != nil {
			defer f.Close()
			return nil, errors.Join(err, recoverRules(l))
		}
		return sync.OnceValue(func() error {
			defer f.Close()
			return recoverRules(l)
		}), nil
	}
}

func installRules(l lease, input []*netlink.Rule) error {
	c, err := openSocket()
	if err != nil {
		return err
	}
	defer c.Close()
	baseline, err := c.list()
	if err != nil {
		return err
	}
	var seed [1]byte
	rand.Read(seed[:])
	plan, err := planRules(input, baseline, seed[0])
	if err != nil || len(plan) == 0 {
		return err
	}
	l.kernel = c
	return l.install(plan)
}
