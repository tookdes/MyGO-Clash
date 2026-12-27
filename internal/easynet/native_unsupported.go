//go:build !windows || (!amd64 && !arm64)

package easynet

import (
	"context"
	"errors"
	"io"
	"net/netip"
)

func openNative(context.Context, netip.Prefix) (io.ReadWriteCloser, error) {
	return nil, errors.New("EasyTier native TUN requires a 64-bit Windows service")
}
