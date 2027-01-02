// Command mihomopatch prepares go.mod's local replacement. Never edit the
// shared module cache or build against an unverified, partially patched tree.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/mod/sumdb/dirhash"
)

type dependency struct {
	module, version, target, patch string
	upstream, patched              string
}

var dependencies = []dependency{
	{"github.com/metacubex/mihomo", "v1.19.36", ".deps/mihomo-v1.19.36-p0", "reload.patch",
		"h1:5HTrhw5wjyQJP2QHD/e2lM1KfPJjlOnXpr3sbbjLDxU=", "h1:GIyoCW2dNCAI0J7YQwxRqv7Vp1VDodxEppK3lQHojnQ="},
	{"github.com/metacubex/sing-tun", "v0.4.30", ".deps/sing-tun-v0.4.30-p1b", "sing-tun.patch",
		"h1:I2uduvwspsREhnEJ3PAOZKE/tIYgwy2TN/ipPWTBjNA=", "h1:57lFIcIF3C+do5Xh2DRvE5snbZaBkHVCUK7E5/bzgrY="},
}

func main() {
	for _, d := range dependencies {
		if err := d.prepare(); err != nil {
			fmt.Fprintln(os.Stderr, "mihomopatch:", d.module, err)
			os.Exit(1)
		}
		fmt.Println("verified", d.module, d.version, d.patched)
	}
}

func (d dependency) verify(dir, want string) error {
	sum, err := dirhash.HashDir(dir, d.module+"@"+d.version, dirhash.Hash1)
	if err != nil {
		return err
	}
	if sum != want {
		return fmt.Errorf("unexpected content in %s: got %s, want %s", dir, sum, want)
	}
	return nil
}

func (d dependency) prepare() error {
	module, version, target := d.module, d.version, d.target
	// Check actual module selection, not just the text of go.mod (go.work,
	// alternate module files, or an upgrade could bypass a versioned replace).
	list := exec.Command("go", "list", "-mod=readonly", "-m", "-json", module)
	list.Stderr = os.Stderr
	out, err := list.Output()
	if err != nil {
		return err
	}
	var selected struct{ Version, Dir string }
	if err := json.Unmarshal(out, &selected); err != nil {
		return err
	}
	abs, err := filepath.Abs(target)
	if err != nil || selected.Version != version || selected.Dir != abs {
		return fmt.Errorf("expected %s => %s, got %s => %s", version, abs, selected.Version, selected.Dir)
	}
	if _, err := os.Lstat(target); err == nil {
		return d.verify(target, d.patched)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// An explicit @version downloads the original module despite replace.
	download := exec.Command("go", "mod", "download", "-json", module+"@"+version)
	download.Stderr = os.Stderr
	out, err = download.Output()
	if err != nil {
		return fmt.Errorf("download %s: %w: %s", module, err, out)
	}
	var src struct{ Dir, Sum string }
	if err := json.Unmarshal(out, &src); err != nil {
		return err
	}
	if src.Sum != d.upstream || src.Dir == "" {
		return fmt.Errorf("unexpected upstream module: %s", src.Sum)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(target), "prepare-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.CopyFS(tmp, os.DirFS(src.Dir)); err != nil {
		return err
	}
	if err := d.verify(tmp, d.upstream); err != nil {
		return err
	}
	cmd := exec.Command("git", "-c", "core.autocrlf=false", "apply", "--unidiff-zero", "--directory="+filepath.ToSlash(tmp), "tools/mihomopatch/"+d.patch)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	if err := d.verify(tmp, d.patched); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil && d.verify(target, d.patched) != nil {
		// Another concurrent build may have published the same tree.
		return err
	}
	return nil
}
