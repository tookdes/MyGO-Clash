package corehost

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
)

// tunTrust lets TUN's interface through firewalld while TUN is on.
//
// With the system and mixed stacks the kernel hands the connections that
// come out of TUN to the core's listener on the interface's address, and
// firewalld's default zones (Fedora's among them) refuse new connections
// on an interface they do not know: every TCP connection through TUN was
// refused before it reached the core. The interface goes to the trusted
// zone at runtime only, so nothing outlives the core's run or a reboot.
type tunTrust struct {
	want    atomic.Pointer[string]
	mu      sync.Mutex
	iface   string // confirmed trusted by the last command
	pending string // change timed out; may still need removal
}

// sync puts TUN's interface, if TUN is on, in the trusted zone, and takes
// out the one put there before if it changed.
func (t *tunTrust) sync(ctx context.Context, device string) {
	if !isPrivileged() {
		return
	}
	t.schedule(ctx, device, t.set)
}

func (t *tunTrust) schedule(ctx context.Context, device string, set func(context.Context, string)) {
	// Snapshot the listener under executorMu, never from a delayed worker.
	// Keep only one pending job, even when firewall-cmd stalls and Mixed
	// recovery repeatedly verifies the same still-active tunnel.
	if ctx.Err() != nil || t.want.Swap(&device) != nil {
		return
	}
	go func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		want := t.want.Swap(nil)
		if ctx.Err() == nil {
			set(ctx, *want)
		}
	}()
}

// release runs with a fresh cleanup deadline. Queued syncs see the canceled
// host context under the same lock and cannot re-add the interface.
func (t *tunTrust) release(ctx context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.set(ctx, "")
}

func (t *tunTrust) set(ctx context.Context, want string) {
	t.reconcile(ctx, want, firewallCmd)
}

func (t *tunTrust) reconcile(ctx context.Context, want string, run func(context.Context, ...string) (string, error)) {
	if ctx.Err() != nil {
		return
	}
	previous := t.iface
	if previous == "" {
		previous = t.pending
	}
	if previous != "" && previous != want {
		if out, err := run(ctx, "--zone=trusted", "--remove-interface="+previous); err != nil {
			// Reload may have removed it already. Only an explicit negative
			// query confirms absence; a timeout must retain cleanup ownership.
			if answer, _ := run(ctx, "--zone=trusted", "--query-interface="+previous); answer != "no" {
				log.Warnln("[TUN] firewalld: could not take %s out of the trusted zone: %v: %s", previous, err, out)
				return
			}
		}
		t.iface, t.pending = "", ""
	}
	if want == "" || ctx.Err() != nil {
		return
	}
	if previous == want {
		// Runtime zone assignments disappear on firewalld reload.
		if _, err := run(ctx, "--zone=trusted", "--query-interface="+want); err == nil {
			t.iface, t.pending = want, ""
			return
		}
		t.iface, t.pending = "", want
	}
	if _, err := run(ctx, "--state"); err != nil {
		return
	}
	if out, err := run(ctx, "--zone=trusted", "--change-interface="+want); err != nil {
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			// The daemon may have processed the change before the CLI died.
			t.pending = want
		}
		log.Warnln("[TUN] firewalld: could not trust %s, connections through TUN may be refused: %v: %s", want, err, out)
		return
	}
	t.iface, t.pending = want, ""
	log.Infoln("[TUN] firewalld: %s is in the trusted zone while TUN is on", want)
}

func firewallCmd(parent context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "firewall-cmd", args...)
	cmd.WaitDelay = 200 * time.Millisecond // descendants may retain the output pipe
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return strings.TrimSpace(string(out)), err
}
