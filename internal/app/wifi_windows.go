package app

import (
	"context"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// wifiSSID returns the name of the Wi-Fi network the computer is on, or ""
// when it is on none, is on a wire, or the system cannot tell.
func wifiSSIDContext(ctx context.Context) (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	out, err := wifiCommand(ctx, dir).Output()
	if err != nil {
		return "", nil // no wlan service: nothing to act on
	}
	return parseNetshInterfaces(string(out)), nil
}

func wifiCommand(ctx context.Context, dir string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "netsh.exe"), "wlan", "show", "interfaces")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.WaitDelay = time.Second
	return cmd
}
