//go:build !windows

package paths

import (
	"os"
	"syscall"
)

func controlDir(_, slug string) (string, error) { return runtimeDir(slug) }

func ownedByMe(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}
