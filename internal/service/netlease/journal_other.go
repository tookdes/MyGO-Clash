//go:build !linux

package netlease

import "os"

// The Linux journal state machines are also exercised on other hosts.
func openJournal(path string) (*os.File, error) { return os.Open(path) }
