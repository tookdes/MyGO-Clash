//go:build !linux

package service

import "net"

func trackConnection(_ net.Conn, pid int) (*launchOwner, error) {
	return trackPeer(pid)
}
