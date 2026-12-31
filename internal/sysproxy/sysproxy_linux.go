package sysproxy

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// DefaultBypass is what skips the proxy on Linux.
var DefaultBypass = []string{"localhost", "127.0.0.1", "::1", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"}

func nativeBackend() backend { return linuxDesktop() }

func linuxDesktop() *desktopBackend {
	return &desktopBackend{
		desktop: os.Getenv("XDG_CURRENT_DESKTOP"),
		has:     func(tool string) bool { _, err := exec.LookPath(tool); return err == nil },
		run: func(parent context.Context, tool string, args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(parent, 2*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, tool, args...)
			cmd.WaitDelay = 250 * time.Millisecond
			out, err := cmd.Output()
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			if err != nil {
				// Arguments and diagnostics may contain a private PAC URL.
				return "", fmt.Errorf("%s: %w", tool, err)
			}
			return strings.TrimSuffix(string(out), "\n"), nil
		},
	}
}

func setManual(p Proxy) error { return linuxDesktop().apply(p) }
func setPAC(url string) error { return linuxDesktop().apply(Proxy{Enabled: true, PAC: url}) }
func setDirect() error        { return linuxDesktop().apply(Proxy{}) }
func get() (Proxy, error)     { return linuxDesktop().get() }
