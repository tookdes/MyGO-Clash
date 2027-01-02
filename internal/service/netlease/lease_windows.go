package netlease

import (
	"errors"
	"net"
	"strings"

	tun "github.com/metacubex/sing-tun"
)

const ServiceRevision = 14

// The creation handle owns the Wintun device; the dynamic WFP session owns
// its filters. No name-based startup sweep can reconstruct this evidence.
func Sweep(string) error { return nil }

func Bind(string) {
	tun.CheckAdapterName = func(name string) error {
		return checkAdapterName(name, net.Interfaces)
	}
}

// Do not let a driver resolve a friendly-name conflict by renaming the
// existing adapter. The creation and LUID checks in sing-tun are still
// required: this snapshot alone cannot grant authority to use a device.
func checkAdapterName(name string, list func() ([]net.Interface, error)) error {
	if strings.TrimSpace(name) == "" || strings.ContainsRune(name, 0) {
		return errors.New("netlease: invalid adapter name")
	}
	devices, err := list()
	if err != nil {
		return err
	}
	for _, dev := range devices {
		if strings.EqualFold(dev.Name, name) {
			return errors.New("netlease: TUN adapter name is already in use")
		}
	}
	return nil
}
