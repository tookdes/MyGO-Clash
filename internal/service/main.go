package service

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// ErrCanceled is returned when the user declined to authorize.
var ErrCanceled = errors.New("the authorization was canceled")

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// Main runs the service command line: run, install or uninstall, with
// --name (the app's slug) and --owner (a UID, or a SID on Windows).
func Main(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: service run|install|uninstall --name NAME --owner USER")
	}
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	name := fs.String("name", "mygo-clash", "the app's name")
	owner := fs.String("owner", "", "the user the service serves")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if !slugRe.MatchString(*name) {
		return fmt.Errorf("invalid name %q", *name)
	}
	cfg := Config{Slug: *name, Owner: *owner}
	if args[0] == "run" || args[0] == "install" {
		if cfg.Owner == "" {
			return errors.New("--owner is required")
		}
		if !validOwner(cfg.Owner) {
			return fmt.Errorf("invalid owner %q", cfg.Owner)
		}
	}
	switch args[0] {
	case "run":
		return runService(cfg)
	case "install":
		return install(cfg)
	case "uninstall":
		return uninstall(cfg.Slug)
	}
	return fmt.Errorf("unknown service command %q", args[0])
}

// copyExecutable copies the running executable to dst, where only the
// administrator can write it.
// Prepare the entire copy before requesting a stop. In particular, lack of
// disk space must not remove a working service registration.
func prepareExecutable(src, dst string) (string, error) {
	name := filepath.Join(filepath.Dir(dst), ".install-"+rand.Text()+filepath.Ext(dst))
	if err := copyExecutable(src, name); err != nil {
		return "", err
	}
	return name, nil
}

func copyExecutable(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("unsafe executable %q", src)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	opened, err := in.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return fmt.Errorf("executable changed: %q", src)
	}
	return replaceFile(dst, in, 0o755)
}

func ensureDir(dir string, mode os.FileMode) error {
	if err := os.MkdirAll(dir, mode); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("unsafe service directory %q", dir)
	}
	return nil
}

// Stage in the destination directory and never unlink a working installation
// before its replacement is ready. Rename replaces the entry, not its target.
func replaceFile(dst string, in io.Reader, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := ensureDir(dir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil {
		return err
	}
	current, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !current.IsDir() || !os.SameFile(current, opened) {
		return fmt.Errorf("service directory changed: %q", dir)
	}
	name := filepath.Base(dst)
	if info, err := root.Lstat(name); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unsafe service file %q", dst)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := ".service-" + rand.Text()
	out, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Chmod(mode)
	}
	if err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return root.Rename(tmp, name)
}
