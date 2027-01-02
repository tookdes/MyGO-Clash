//go:build !linux

package corehost

import "context"

// tunTrust is for firewalld, on Linux.
type tunTrust struct{ dir string }

func (*tunTrust) sync(context.Context, string) {}
func (*tunTrust) release(context.Context)      {}
