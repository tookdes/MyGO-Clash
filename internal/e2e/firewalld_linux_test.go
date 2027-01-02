//go:build linux

package e2e

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// A deliberately small runtime-zone responder on the scratch rootfs. It
// survives both fixture processes. No host socket, D-Bus or firewalld is
// mounted. The core and service still use real D-Bus messages and journals.
type testFirewall struct {
	mu            sync.Mutex
	adds, removes int
	confirmed     bool
	resolved      testResolved
	err           error
}

func newTestFirewall(t *testing.T) *testFirewall {
	t.Helper()
	if !sandbox() || os.Getpid() != 1 {
		t.Fatal("refusing to bind test bus outside isolated PID 1")
	}
	if err := os.MkdirAll("/run/dbus", 0755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", "/run/dbus/system_bus_socket")
	if err != nil {
		t.Fatal(err)
	}
	f := new(testFirewall)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			err = f.serve(c)
			c.Close()
			if err != nil && !errors.Is(err, io.EOF) {
				f.mu.Lock()
				f.err = err
				f.mu.Unlock()
			}
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
		if f.err != nil {
			t.Error(f.err)
		}
	})
	return f
}

func (f *testFirewall) serve(c net.Conn) error {
	const busID = "1234567890abcdef1234567890abcdef"
	r := bufio.NewReader(c)
	for _, step := range [][2]string{{"\x00AUTH\r\n", "REJECTED EXTERNAL\r\n"}, {"AUTH EXTERNAL\r\n", "OK " + busID + "\r\n"}, {"BEGIN\r\n", ""}} {
		s, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if s != step[0] {
			return errors.New("unexpected test bus handshake")
		}
		if step[1] != "" {
			if _, err := io.WriteString(c, step[1]); err != nil {
				return err
			}
		}
	}
	for {
		m, err := dbus.DecodeMessage(r)
		if err != nil {
			return err
		}
		method := m.Headers[dbus.FieldMember].Value()
		var result any
		switch method {
		case "Hello":
			result = ":1.15"
		case "GetId":
			result = busID
		case "GetNameOwner":
			if len(m.Body) != 1 {
				return errors.New("malformed owner query")
			}
			switch m.Body[0] {
			case "org.fedoraproject.FirewallD1":
				result = ":1.42"
			case "org.freedesktop.resolve1":
				result = ":1.43"
			default:
				return errors.New("unexpected bus target")
			}
		default:
			if m.Headers[dbus.FieldDestination].Value() == ":1.43" {
				result, err = f.resolved.call(m)
				if err != nil {
					return err
				}
				break
			}
			if m.Headers[dbus.FieldDestination].Value() != ":1.42" || m.Headers[dbus.FieldPath].Value() != dbus.ObjectPath("/org/fedoraproject/FirewallD1") || m.Headers[dbus.FieldInterface].Value() != "org.fedoraproject.FirewallD1.zone" || m.Flags&dbus.FlagNoAutoStart == 0 {
				return errors.New("firewalld request not pinned to runtime owner")
			}
			result, err = f.call(method, m.Body)
			if err != nil {
				return err
			}
		}
		reply := dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldReplySerial: dbus.MakeVariant(m.Serial()),
		}}
		if result != nil {
			reply.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(result))
			reply.Body = []any{result}
		}
		if err := reply.EncodeTo(c, binary.LittleEndian); err != nil {
			return err
		}
	}
}

func (f *testFirewall) call(method any, args []any) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if method == "getZoneOfInterface" && len(args) == 1 && args[0] == "mygo-ci0" {
		if f.adds > f.removes {
			f.confirmed = true
			return "trusted", nil
		}
		return "", nil
	}
	if len(args) != 2 || args[0] != "trusted" || args[1] != "mygo-ci0" {
		return "", errors.New("unexpected firewalld arguments")
	}
	switch {
	case method == "addInterface" && f.adds == f.removes:
		f.adds++
	case method == "removeInterface" && f.adds == f.removes+1:
		f.removes++
		f.confirmed = false
	default:
		return "", fmt.Errorf("unexpected firewalld mutation %v", method)
	}
	return "trusted", nil
}

func (f *testFirewall) check(t *testing.T, dir string, round int, active bool) {
	t.Helper()
	path := filepath.Join(dir, "firewalld.json")
	deadline := time.Now().Add(4 * time.Second)
	for {
		f.mu.Lock()
		adds, removes, confirmed, err := f.adds, f.removes, f.confirmed, f.err
		f.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		fi, statErr := os.Lstat(path)
		if active && confirmed && adds == round && removes == round-1 && statErr == nil && fi.Mode().IsRegular() && fi.Mode().Perm() == 0600 {
			return
		}
		if !active && !confirmed && adds == round && removes == round && errors.Is(statErr, os.ErrNotExist) {
			return
		}
		if !active || time.Now().After(deadline) {
			t.Fatalf("runtime zone active=%v: add=%d remove=%d readback=%v journal=%v", active, adds, removes, confirmed, statErr)
		}
		select {
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}
