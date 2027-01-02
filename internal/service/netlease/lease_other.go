//go:build !linux

package netlease

// No service change on platforms that don't use Linux policy rules.
const ServiceRevision = 13

func Bind(string)        {}
func Sweep(string) error { return nil }
