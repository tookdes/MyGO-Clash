//go:build !windows

package service

import "context"

func checkStatus(ctx context.Context, slug string, probe statusProbe) (Status, error) {
	return checkServiceSocket(ctx, Layout(slug).Unit, probe)
}
