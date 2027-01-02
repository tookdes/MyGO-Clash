package netlease

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	nl "github.com/mdlayher/netlink"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func TestRuleFingerprint(t *testing.T) {
	r := netlink.NewRule()
	r.Family, r.Priority, r.Table, r.IifName = unix.AF_INET6, 9002, 2022, "mygo-ci0"
	r.Src = netip.MustParsePrefix("2001:db8::/64")
	r.Dport = netlink.NewRulePortRange(53, 53)
	r.Invert = true
	want, err := encode(r, firstTag)
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := nl.UnmarshalAttributes(want.data[headerLen:])
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(attrs)
	attrs = append(attrs, nl.Attribute{Type: unix.FRA_SUPPRESS_PREFIXLEN, Data: []byte{255, 255, 255, 255}})
	body, err := nl.MarshalAttributes(attrs)
	if err != nil {
		t.Fatal(err)
	}
	dump := append(slices.Clone(want.data[:headerLen]), body...)
	dump[4] = 252
	binary.NativeEndian.PutUint32(dump[8:], unix.FIB_RULE_INVERT|unix.FIB_RULE_IIF_DETACHED)
	if got, err := fingerprint(dump); err != nil || got.identity != want.identity {
		t.Fatal("dynamic flags or attribute ordering changed identity", err)
	}
	for _, change := range []func(*netlink.Rule){
		func(r *netlink.Rule) { r.Invert = false }, func(r *netlink.Rule) { r.Table++ }, func(r *netlink.Rule) { r.Dport = nil }, func(r *netlink.Rule) { r.IifName = "other" }, func(r *netlink.Rule) { r.Src = netip.MustParsePrefix("2001:db8::/32") },
	} {
		copy := *r
		change(&copy)
		if got, err := encode(&copy, firstTag); err != nil || got.identity == want.identity {
			t.Fatal("lost a selector", err)
		}
	}
	if _, err := fingerprint(dump[:9]); err == nil {
		t.Fatal("accepted short header")
	}
}

func TestSinglePortKernelMask(t *testing.T) {
	for _, src := range []bool{false, true} {
		for _, end := range []uint16{53, 54} {
			r := netlink.NewRule()
			r.Family, r.Priority, r.Table = unix.AF_INET, 9001, 254
			kind := uint16(fraDportMask)
			if src {
				kind = fraSportMask
				r.Sport = netlink.NewRulePortRange(53, end)
			} else {
				r.Dport = netlink.NewRulePortRange(53, end)
			}
			want, err := encode(r, firstTag)
			if err != nil {
				t.Fatal(err)
			}
			for _, mask := range []uint16{0xffff, 0xfffe} {
				attr, err := nl.MarshalAttributes([]nl.Attribute{{Type: kind, Data: binary.NativeEndian.AppendUint16(nil, mask)}})
				if err != nil {
					t.Fatal(err)
				}
				got, err := fingerprint(append(slices.Clone(want.data), attr...))
				if err != nil || (got.identity == want.identity) != (end == 53 && mask == 0xffff) {
					t.Fatalf("src=%t end=%d mask=%x: %v", src, end, mask, err)
				}
			}
		}
	}
}

func TestPlanNeverClaimsOccupiedSlots(t *testing.T) {
	r := netlink.NewRule()
	r.Family, r.Priority, r.Table = unix.AF_INET, 9000, 2022
	a, err := encode(r, firstTag)
	if err != nil {
		t.Fatal(err)
	}
	b := *r
	b.Table = 4242
	plan, err := planRules([]*netlink.Rule{r, &b}, []rule{a}, 0)
	if err != nil || len(plan) != 2 || plan[0].Slot == a.Slot || plan[1].Slot == a.Slot || plan[0].Slot == plan[1].Slot {
		t.Fatal("ambiguous selection", err)
	}
}
