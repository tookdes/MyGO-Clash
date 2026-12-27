package easynet

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// Guard runs as a dedicated copy of this executable on macOS. It never
// discovers or adopts an existing process. Only the child it starts is killed.
func Guard(args []string) error {
	if runtime.GOOS != "darwin" || len(args) != 7 || !filepath.IsAbs(args[0]) || filepath.Base(args[0]) != "easytier-core" || args[1] != "-c" || args[3] != "-r" || args[5] != "-m" {
		return errors.New("invalid EasyTier supervisor arguments")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		cancel()
	}()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
