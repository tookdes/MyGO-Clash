package app

import (
	"fmt"
	"os"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
)

// Exercise the actual launcher selection against a nonexistent test-only IPC
// socket. This never launches a core, queries the real helper, or touches TUN.
func TestTUNRestartWithMissingServiceSocket(t *testing.T) {
	a := newDashTestApp(t)
	a.slug = fmt.Sprintf("test-tun-%d", os.Getpid())
	a.core = new(coremgr.Manager)
	if _, _, err := a.settings.Update(func(s *config.Settings) { s.CoreMode = "service"; s.Tun.Enabled = true }); err != nil {
		t.Fatal(err)
	}
	launcher := a.launcher(t.Context()).primary
	if got := launcher.Mode(); got != "service" {
		t.Fatalf("TUN requested; transient helper outage selected %q, want service", got)
	}
}
