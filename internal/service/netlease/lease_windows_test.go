package netlease

import (
	"errors"
	"net"
	"testing"
)

func TestAdapterNameConflictNeverAdoptsAnotherInterface(t *testing.T) {
	// Deliberately no Wintun driver, OS adapter enumeration or host writes.
	list := func() ([]net.Interface, error) {
		return []net.Interface{{Name: "Ethernet", Index: 1}, {Name: "MyGO-TUN", Index: 9}}, nil
	}
	for _, name := range []string{"", "\t", "tun\x00suffix", "Ethernet", "mygo-tun", "MyGO-TUN"} {
		if err := checkAdapterName(name, list); err == nil {
			t.Fatalf("accepted occupied or invalid name %q", name)
		}
	}
	if err := checkAdapterName("MyGO-TUN2", list); err != nil {
		t.Fatal(err)
	}
	denied := errors.New("enumeration failure")
	if err := checkAdapterName("MyGO-TUN2", func() ([]net.Interface, error) { return nil, denied }); !errors.Is(err, denied) {
		t.Fatal("failed enumeration treated as an empty system")
	}
}
