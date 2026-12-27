//go:build !windows

package secure

import "os"

// CreateTemp already uses mode 0600 on Unix.
func protectTemp(string, os.FileMode) error { return nil }
