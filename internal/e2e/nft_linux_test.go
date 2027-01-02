//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"

	"github.com/metacubex/nftables"
	"github.com/metacubex/nftables/expr"
)

// Only construct inside TestLinuxIsolatedTUN's disposable network namespace.
// The test process never deletes anything on behalf of the product.
type redirectFixture struct {
	conn     *nftables.Conn
	baseline map[string]nftables.Table
	markers  map[string]string
}

func newRedirectFixture(t *testing.T) *redirectFixture {
	t.Helper()
	if !sandbox() || os.Getpid() != 1 {
		t.Fatal("refusing to create nftables fixtures outside the isolated container")
	}
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	f := &redirectFixture{conn: c, markers: map[string]string{"mihomo": "keep_upstream", "mygo_foreign": "keep_similar"}}
	for name, marker := range f.markers {
		table := c.CreateTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: name})
		c.AddChain(&nftables.Chain{Table: table, Name: marker})
	}
	if err := c.Flush(); err != nil {
		t.Fatal("seed foreign nftables state:", err)
	}
	f.baseline = f.tables(t)
	f.checkReleased(t)
	return f
}

func (f *redirectFixture) tables(t *testing.T) map[string]nftables.Table {
	t.Helper()
	tables, err := f.conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]nftables.Table)
	for _, table := range tables {
		out[table.Name] = *table
	}
	return out
}

func (f *redirectFixture) extra(t *testing.T) map[string]nftables.Table {
	t.Helper()
	now := f.tables(t)
	for name, before := range f.baseline {
		if after, ok := now[name]; !ok || after != before {
			t.Fatalf("foreign table changed: %+v -> %+v", before, after)
		}
		delete(now, name)
	}
	for name, marker := range f.markers {
		table := f.baseline[name]
		if chain, err := f.conn.ListChain(&table, marker); err != nil || chain == nil || chain.Name != marker {
			t.Fatalf("foreign chain %s/%s missing: %v", name, marker, err)
		}
	}
	return now
}

func (f *redirectFixture) checkActive(t *testing.T) {
	t.Helper()
	added := f.extra(t)
	if len(added) != 1 {
		t.Fatalf("want one owned redirect table, got %+v", added)
	}
	for name, table := range added {
		if !strings.HasPrefix(name, "mygo_") || table.Flags != 2 {
			t.Fatalf("not an ephemeral socket-owned table: %+v", table)
		}
		rules, err := f.conn.GetRules(&table, &nftables.Chain{Name: "output", Table: &table})
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range rules {
			var redirect, counted bool
			for _, e := range rule.Exprs {
				switch v := e.(type) {
				case *expr.Redir:
					redirect = true
				case *expr.Counter:
					counted = v.Packets > 0 && v.Bytes > 0
				}
			}
			if redirect && counted {
				return
			}
		}
	}
	t.Fatal("TCP payload arrived without a packet counted by the active nftables redirect rule")
}

func (f *redirectFixture) checkReleased(t *testing.T) {
	t.Helper()
	if added := f.extra(t); len(added) > 0 {
		t.Fatalf("redirect table survived owner: %+v", added)
	}
}
