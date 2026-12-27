package easynet

import (
	"context"
	"os/exec"
	"runtime"
	"syscall"
)

func externalCommand(ctx context.Context, path string, args ...string) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd, nil
}

func startExternal(cmd *exec.Cmd) (func(), error) {
	// Linux delivers Pdeathsig on exit of the creating thread, not just the
	// process. Keep it alive until the supervised child has been reaped.
	runtime.LockOSThread()
	if err := cmd.Start(); err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	return runtime.UnlockOSThread, nil
}
