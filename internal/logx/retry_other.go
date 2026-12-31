//go:build !windows

package logx

func retryLogOp(op func() error) error { return op() }
