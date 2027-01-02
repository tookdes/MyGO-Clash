//go:build linux

package netlease

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/metacubex/nftables"
)

// NFT_TABLE_F_OWNER, without NFT_TABLE_F_PERSIST. The kernel removes the
// table, chains, sets and hooks when this exact netlink socket is released,
// including SIGKILL before userspace gets the ACK. A PID, table name or
// on-disk delete instruction is neither required nor sufficient for release.
const nftSocketOwner = 1 << 1

func openRedirect() (*nftables.Conn, *nftables.Table, error) {
	c, err := nftables.New(nftables.AsLasting())
	if err != nil {
		return nil, nil, err
	}
	table, err := createRedirect(c, "mygo_"+rand.Text())
	if err != nil {
		return nil, nil, errors.Join(err, c.CloseLasting())
	}
	return c, table, nil
}

// CreateTable requests NLM_F_EXCL. The random suffix also lets independent
// listeners coexist; no path ever takes over the upstream "mihomo" table.
// Confirm the lease before sing-tun can add even the first hook.
func createRedirect(c *nftables.Conn, name string) (*nftables.Table, error) {
	want := nftables.Table{Name: name, Family: nftables.TableFamilyINet, Flags: nftSocketOwner}
	c.CreateTable(&want)
	if err := c.Flush(); err != nil {
		return nil, fmt.Errorf("netlease: create exclusive socket-owned nftables table: %w", err)
	}
	got, err := c.ListTableOfFamily(want.Name, want.Family)
	if err != nil {
		return nil, fmt.Errorf("netlease: read back redirect table: %w", err)
	}
	if got.Name != want.Name || got.Family != want.Family || got.Flags != nftSocketOwner {
		return nil, errors.New("netlease: kernel did not confirm temporary nftables ownership")
	}
	return got, nil
}
