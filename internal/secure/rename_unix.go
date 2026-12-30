//go:build !windows

package secure

import "os"

// RenameAtomic replaces path with a closed temporary file in the same directory.
func RenameAtomic(tmp, path string) error { return os.Rename(tmp, path) }
