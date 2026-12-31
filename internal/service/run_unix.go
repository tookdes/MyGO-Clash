//go:build !windows

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

func prepareDirs(p Paths) error {
	// These are shared installation paths: check, never change permissions.
	for _, dir := range []string{filepath.Dir(p.Bin), filepath.Dir(p.Unit)} {
		if err := ensureDir(dir, 0o755); err != nil {
			return err
		}
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("untrusted installation directory %q", dir)
		}
	}
	for _, dir := range []string{p.Home, p.Logs, filepath.Dir(p.CoreSocket)} {
		if err := ensureDir(dir, 0o700); err != nil {
			return err
		}
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("untrusted service directory %q", dir)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func removeFiles(paths ...string) error {
	var errs []error
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func runService(cfg Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	relocate(cfg)
	return Run(ctx, cfg)
}
