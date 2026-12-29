//go:build !windows && !darwin

package sysproxy

func nativeBackend() backend { return nil }
