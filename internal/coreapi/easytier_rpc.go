package coreapi

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// EasyTierRPC returns the same address for easytier-core and easytier-cli.
// The core accepts a bare port (or 0 for an unpredictable one); the CLI
// requires a socket address. The managed instance is always on this machine.
func EasyTierRPC(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "127.0.0.1:15888", nil
	}
	if port, err := strconv.ParseUint(raw, 10, 16); err == nil && port > 0 {
		return "127.0.0.1:" + strconv.Itoa(int(port)), nil
	}
	if host, port, ok := strings.Cut(raw, ":"); ok && strings.EqualFold(host, "localhost") {
		raw = "127.0.0.1:" + port
	}
	addr, err := netip.ParseAddrPort(raw)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 {
		return "", errors.New("EasyTier RPC: enter a port from 1 to 65535 or a loopback address such as 127.0.0.1:15888")
	}
	return addr.String(), nil
}
