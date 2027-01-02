//go:build !linux && !windows && !darwin

package netlease

// Non-desktop targets do not install a TUN helper.
const ServiceRevision = 13

func Bind(string)        {}
func Sweep(string) error { return nil }
