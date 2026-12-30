//go:build !windows

package service

import (
	"context"
	"errors"
	"net/http"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func checkStatus(ctx context.Context, _ string, probe statusProbe) (Status, error) {
	s, err := probe.attempt(ctx)
	var ae *coreapi.APIError
	if err != nil && !(errors.As(err, &ae) && ae.Status == http.StatusForbidden) {
		return s, ErrNotInstalled
	}
	return s, err
}
