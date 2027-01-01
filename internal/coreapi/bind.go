package coreapi

import (
	"context"
	"net/http"
)

// BindAvailable checks the socket that prevented a specific apply. A
// positive result allows a new preflight, never publication of a listener.
func (c *Client) BindAvailable(ctx context.Context, id string) (bool, error) {
	var result bool
	err := c.do(ctx, http.MethodPost, PathRetryBind, nil, id, &result)
	return result, err
}
