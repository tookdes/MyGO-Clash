package easynet

import (
	"context"
	"os"
	"os/exec"
)

// Darwin has no Pdeathsig. A dedicated helper owns the child and reads a
// private pipe. Only the host holds the write end, even across a SIGKILL.
func externalCommand(ctx context.Context, path string, args ...string) (*exec.Cmd, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, self, append([]string{"easytier-guard", path}, args...)...)
	pipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	cmd.Cancel = pipe.Close
	return cmd, nil
}

func startExternal(cmd *exec.Cmd) (func(), error) { return func() {}, cmd.Start() }
