//go:build windows

package easynet

import (
	"os/exec"
	"syscall"
)

// hideExternal keeps the easytier-core console window from flashing when the
// app (a GUI program with no console) starts it.
func hideExternal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
