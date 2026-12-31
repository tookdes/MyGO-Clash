package coreapi

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestMixedAcceptLoop(t *testing.T) {
	for _, method := range []byte{0, 2, 255} {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		done := make(chan bool, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				done <- false
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			var greeting [4]byte
			_, err = io.ReadFull(conn, greeting[:])
			_, _ = conn.Write([]byte{5, method})
			var next [1]byte
			n, stop := conn.Read(next[:])
			done <- err == nil && greeting == [4]byte{5, 2, 0, 2} && n == 0 && stop == io.EOF
		}()
		err = ProbeMixed(t.Context(), port)
		ln.Close()
		if !<-done || (err == nil) != (method != 255) {
			t.Fatal("unexpected handshake or destination", method, err)
		}
		if ProbeMixed(t.Context(), port) == nil {
			t.Fatal("dead listener reported ready")
		}
	}
}
