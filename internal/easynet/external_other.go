//go:build !windows && !darwin && !linux

package easynet

import (
	"context"
	"os/exec"
)

func externalCommand(ctx context.Context, path string, args ...string) (*exec.Cmd, error) {
	return exec.CommandContext(ctx, path, args...), nil
}

func startExternal(cmd *exec.Cmd) (func(), error) { return func() {}, cmd.Start() }
