//go:build !windows && !darwin && !linux

package sysproxy

func nativeBackend() backend { return nil }
