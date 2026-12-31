//go:build !windows

package sysproxy

import "context"

// Other desktops rely on periodic observation.
func watchProxyChanges(context.Context) <-chan struct{} { return nil }
