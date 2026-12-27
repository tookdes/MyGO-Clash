//go:build !windows

package corehost

import (
	"fmt"
	"os"
	"syscall"
)

func processIdentity() string {
	s := fmt.Sprintf("euid=%d egid=%d", os.Geteuid(), os.Getegid())
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err == nil {
		s += fmt.Sprintf(" nofile=%d/%d", lim.Cur, lim.Max)
	}
	for _, path := range []string{"/proc/self/fd", "/dev/fd"} {
		if files, err := os.ReadDir(path); err == nil {
			return fmt.Sprintf("%s fd=%d", s, len(files))
		}
	}
	return s
}
