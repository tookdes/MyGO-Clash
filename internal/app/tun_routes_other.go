//go:build !windows && !darwin && !linux

package app

import (
	"errors"
	"net/netip"
)

func tunRoutes(index, table int) (map[netip.Prefix]bool, error) {
	return nil, errors.ErrUnsupported
}
