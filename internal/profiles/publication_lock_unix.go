//go:build !windows

package profiles

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockPublication(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}
