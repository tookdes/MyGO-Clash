package coreapi

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

// ProbeMixed verifies the local accept loop and SOCKS negotiation only. It
// never sends credentials, a destination, a DNS query or an outbound request.
func ProbeMixed(ctx context.Context, port int) error {
	if port <= 0 || port > 65535 {
		return errors.New("invalid mixed port")
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{5, 2, 0, 2}); err != nil {
		return err
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 5 || (reply[1] != 0 && reply[1] != 2) {
		return errors.New("unexpected mixed proxy handshake")
	}
	return nil
}
