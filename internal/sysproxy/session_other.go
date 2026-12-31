//go:build !windows

package sysproxy

// SessionEnding requires no special handling outside WinINet.
func SessionEnding() {}
