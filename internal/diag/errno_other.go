//go:build !windows

package diag

func platformErrno(error) string { return "" }
