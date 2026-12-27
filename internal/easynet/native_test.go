package easynet

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"
)

func TestNativePrefix(t *testing.T) {
	for _, s := range []string{"", "10.1.1.1", "10.1.1.1/0", "10.1.1.1/15", "10.1.1.1/31", "10.1.1.1/32", "10.1.1.0/24", "10.1.1.255/24", "127.0.0.2/24", "100.64.1.2/24", "192.0.2.1/24", "fc00::1/64"} {
		if _, err := nativePrefix(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	p, err := nativePrefix("172.16.4.1/24")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"172.16.4.128/25", "172.16.0.0/16", "172.16.4.2/32"} {
		if nativeConflict(p, netip.MustParsePrefix(s)) == nil {
			t.Errorf("missed overlap with %s", s)
		}
	}
	if err := nativeConflict(p, netip.MustParsePrefix("172.16.5.1/24")); err != nil {
		t.Fatal(err)
	}
}

func nativeTestPacket(src, dst byte) []byte {
	b := make([]byte, 28)
	b[0], b[3], b[8], b[9] = 0x45, 28, 64, 17
	copy(b[12:20], []byte{10, 1, 2, src, 10, 1, 2, dst})
	return b
}

func TestNativeEndpoint(t *testing.T) {
	p := netip.MustParsePrefix("10.1.2.1/24")
	out, in := nativeTestPacket(1, 2), nativeTestPacket(2, 1)
	if !nativePacket(p, out, false) || !nativePacket(p, in, true) || nativePacket(p, out, true) || nativePacket(p, in, false) {
		t.Fatal("wrong packet direction")
	}
	for _, b := range [][]byte{nil, in[:19], in[:27], nativeTestPacket(0, 1), nativeTestPacket(255, 1), nativeTestPacket(1, 1), nativeTestPacket(2, 3)} {
		if nativePacket(p, b, true) {
			t.Errorf("accepted %x", b)
		}
	}
	for index, value := range map[int]byte{0: 0x46, 3: 27, 9: 4, 12: 192, 16: 192} {
		b := nativeTestPacket(2, 1)
		b[index] = value
		if nativePacket(p, b, true) {
			t.Errorf("accepted change at %d", index)
		}
	}
}

type mockNative struct {
	closed chan struct{}
	fault  chan error
}

func (m mockNative) Read([]byte) (int, error) {
	<-m.closed
	return 0, io.ErrClosedPipe
}

func (m mockNative) Write(b []byte) (int, error) { return len(b), nil }
func (m mockNative) Close() error                { close(m.closed); return nil }

func (m mockNative) SendPacket(context.Context, []byte) error { return nil }
func (m mockNative) ReceivePacket(ctx context.Context) ([]byte, error) {
	select {
	case err := <-m.fault:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestNativeCleanup(t *testing.T) {
	for _, fail := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		m := mockNative{make(chan struct{}), make(chan error, 1)}
		stop, failed := pumpNative(ctx, m, netip.MustParsePrefix("10.1.2.1/24"), m)
		if fail {
			m.fault <- io.ErrUnexpectedEOF
		} else {
			cancel()
		}
		select {
		case <-m.closed:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatal("device not released")
		}
		cancel()
		stop()
		stop()
		select {
		case err := <-failed:
			if !fail || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("unexpected failure: %v", err)
			}
		default:
			if fail {
				t.Fatal("receive error not reported")
			}
		}
	}
}
