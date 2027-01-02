//go:build linux

package netlease

import (
	"encoding/binary"
	"testing"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"github.com/metacubex/nftables"
	"golang.org/x/sys/unix"
)

// Exercise the actual encoded messages without opening a netfilter socket.
func TestRedirectRequiresExclusiveEphemeralTable(t *testing.T) {
	const newTable = unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWTABLE
	const getTable = unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETTABLE
	for _, tc := range []struct {
		name   string
		refuse bool
		flags  uint32
		ok     bool
	}{
		{"owned", false, 2, true},
		{"name collision", true, 2, false},
		{"ownership ignored", false, 0, false},
		{"persistent", false, 6, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent netlink.Message
			var calls int
			mock := func(req []netlink.Message) ([]netlink.Message, error) {
				calls++
				switch calls {
				case 1:
					if len(req) != 3 || req[1].Header.Type != newTable || req[1].Header.Flags&netlink.Excl == 0 {
						t.Fatalf("not an exclusive create: %+v", req)
					}
					sent = req[1]
					if tc.refuse {
						return nltest.Error(int(unix.EEXIST), req[1:])
					}
					return nltest.Error(0, req[1:])
				case 2:
					if tc.refuse || len(req) != 1 || req[0].Header.Type != getTable {
						t.Fatalf("unexpected operation: %+v", req)
					}
					attrs, err := netlink.UnmarshalAttributes(sent.Data[4:])
					if err != nil {
						t.Fatal(err)
					}
					for _, attr := range attrs {
						if attr.Type == unix.NFTA_TABLE_FLAGS {
							if binary.BigEndian.Uint32(attr.Data) != 2 {
								t.Fatal("wrong create flags")
							}
							binary.BigEndian.PutUint32(attr.Data, tc.flags)
						}
					}
					sent.Data = append(sent.Data[:4], nltest.MustMarshalAttributes(attrs)...)
					sent.Header = req[0].Header
					sent.Header.Type = newTable
					sent.Header.Flags = 0
					return []netlink.Message{sent}, nil
				default:
					t.Fatalf("unexpected fallback or deletion: %+v", req)
					return nil, nil
				}
			}
			c, err := nftables.New(nftables.WithTestDial(mock), nftables.AsLasting())
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseLasting()
			table, err := createRedirect(c, "fixture")
			if (err == nil) != tc.ok || (table != nil) != tc.ok || (calls == 1) != tc.refuse {
				t.Fatalf("calls=%d table=%v error=%v", calls, table, err)
			}
		})
	}
}
