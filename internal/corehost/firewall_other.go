//go:build !linux

package corehost

import "context"

// tunTrust is for firewalld, on Linux.
type tunTrust struct{}

func (*tunTrust) sync(context.Context, string) {}
func (*tunTrust) release(context.Context)      {}
