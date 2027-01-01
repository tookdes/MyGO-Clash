package easynet

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func validGuardArgs(args []string) bool {
	if len(args) != 7 || !filepath.IsAbs(args[0]) || filepath.Base(args[0]) != "easytier-core" || args[1] != "-c" || args[3] != "-r" || args[5] != "-m" {
		return false
	}
	dir, name := filepath.Dir(args[0]), filepath.Base(args[2])
	rpc, err := coreapi.EasyTierRPC(args[4])
	return err == nil && rpc == args[4] && filepath.Base(dir) == "bin" &&
		args[2] == filepath.Join(filepath.Dir(dir), name) && strings.HasPrefix(name, runtimePrefix) && strings.HasSuffix(name, ".toml") &&
		strings.HasPrefix(args[6], "mygo-") && len(args[6]) > len("mygo-")
}

// Guard runs as a dedicated copy of this executable on macOS. It never
// discovers or adopts an existing process. Only the child it starts is killed.
func Guard(args []string) error {
	if runtime.GOOS != "darwin" || !validGuardArgs(args) {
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
