package sysproxy

import "testing"

type captureRepair struct {
	*changingLAN
	lease   *Lease
	journal []change
}

func (b *captureRepair) write(k target, v value) error {
	journal, err := b.lease.load()
	if err != nil {
		return err
	}
	b.journal = journal
	return b.fakeOS.write(k, v)
}

type repairDesktop struct{ *fakeOS }

func (*repairDesktop) plan(k target, cur value, p Proxy) (value, error) {
	return (&desktopBackend{}).plan(k, cur, p)
}

func TestLeaseRepairDomainsFollowOnlyDisplacedLeasedRoute(t *testing.T) {
	l, b := fakeLease(t)
	l.os = &repairDesktop{b}
	list := target{Service: kde, Field: domains}
	mode := target{Service: kde, Field: "mode"}
	independent := target{Service: gnome, Field: domains}
	newList := target{Service: "new", Field: domains}
	newRoute := target{Service: "new", Field: web}
	b.keys = []target{list, mode, independent}
	original := value{Server: "office"}
	b.current[list] = original
	b.current[mode] = value{Server: "0"}
	p := Proxy{Enabled: true, Host: "localhost", Port: 7897, Bypass: []string{"local"}}
	if err := l.Set(p); err != nil {
		t.Fatal(err)
	}
	// A bypass-only edit survives even a subsequent full takeover.
	edited := value{Server: "edited"}
	b.current[list] = edited
	if err := l.Repair(p); err != nil {
		t.Fatal(err)
	}
	b.keys = append(b.keys, newList, newRoute)
	other := value{Server: "competitor"}
	b.current[list], b.current[mode] = other, value{Server: "2"}
	b.current[independent], b.current[newList], b.current[newRoute] = other, other, other
	if err := l.Repair(p); err != nil || b.current[list].Server != "local" || b.current[mode].Server != "1" {
		t.Fatal("repair", err, b.current)
	}
	reopened := &Lease{path: l.path, sealer: l.sealer, os: l.os}
	if err := reopened.Restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.current[list] != edited || b.current[mode].Server != "0" || b.current[independent] != other || b.current[newList] != other || b.current[newRoute] != other {
		t.Fatal("wrong restoration point", b.current)
	}
}

func TestLeaseRepairInvalidJournalDoesNotTakeOverNewTargets(t *testing.T) {
	l, b := fakeLease(t)
	if err := l.sealer.WriteFile(l.path, []byte("[]"), leaseLabel); err != nil {
		t.Fatal(err)
	}
	p := Proxy{Enabled: true, Host: "localhost", Port: 7897}
	if err := l.Repair(p); err == nil || b.writes != 0 {
		t.Fatalf("invalid journal: err=%v writes=%d", err, b.writes)
	}
}

func TestLeaseCrashDuringGuardRepair(t *testing.T) {
	l, b := fakeLease(t)
	k := target{Field: "LAN"}
	lan := &captureRepair{changingLAN: &changingLAN{fakeOS: b}, lease: l}
	l.os = lan
	b.keys = []target{k}
	original := value{Flags: 9, Server: "disabled:80"}
	b.current[k] = original
	p := Proxy{Enabled: true, Host: "localhost", Port: 7897}
	if err := l.Set(p); err != nil {
		t.Fatal(err)
	}
	external := value{Flags: 5, PAC: "https://other/pac"}
	b.current[k] = external
	if err := l.Repair(p); err != nil {
		t.Fatal(err)
	}
	// Restart from the write-ahead record with either possible OS state.
	for _, cur := range []value{b.current[k], external} {
		if err := l.save(lan.journal); err != nil {
			t.Fatal(err)
		}
		b.current[k] = cur
		want := original
		if cur == external {
			want = external
		}
		reopened := &Lease{path: l.path, sealer: l.sealer, os: b}
		if err := reopened.Restore(t.Context()); err != nil || b.current[k] != want {
			t.Fatalf("crash with %+v: %v got %+v, want %+v", cur, err, b.current[k], want)
		}
	}
}

func TestLeaseGuardRepairRestorationPoint(t *testing.T) {
	k := target{Field: "LAN"}
	original := value{Flags: 15, Server: "http=corp:80;https=corp:443", PAC: "https://corp/pac", Bypass: "office"}
	other := value{Flags: 3, Server: "other:8888", Bypass: "other"}
	manual := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897, Bypass: []string{"local"}}
	for _, want := range []Proxy{manual, {Enabled: true, PAC: "http://localhost/pac"}} {
		for _, scenario := range []string{"repaired", "external after repair", "explicit takeover", "failed repair", "edited bypass"} {
			t.Run(scenario, func(t *testing.T) {
				l, b := fakeLease(t)
				lan := &changingLAN{fakeOS: b}
				l.os = lan
				b.keys = []target{k}
				b.current[k] = original
				if err := l.Set(want); err != nil {
					t.Fatal(err)
				}
				active := b.current[k]
				for _, external := range []value{other, {Flags: 5, PAC: "https://other/pac"}, {Flags: 1, Server: manual.Server()}, other} {
					b.current[k] = external
					l = &Lease{path: l.path, sealer: l.sealer, os: lan}
					if err := l.Repair(want); err != nil || b.current[k] != active {
						t.Fatal("did not reclaim route", err, b.current[k])
					}
				}
				expected := original
				switch scenario {
				case "external after repair":
					b.current[k], expected = other, other
				case "explicit takeover":
					b.current[k], expected = other, other
					if err := l.Set(want); err != nil {
						t.Fatal(err)
					}
				case "failed repair":
					b.current[k], expected = other, other
					b.failAt = b.writes + 1
					if err := l.Repair(want); err == nil || b.current[k] != other {
						t.Fatal("failed repair did not roll back to its immediate predecessor", err)
					}
				case "edited bypass":
					active.Bypass = "edited"
					b.current[k] = active
					expected.Bypass = active.Bypass
					if err := l.Repair(want); err != nil {
						t.Fatal(err)
					}
				}
				reopened := &Lease{path: l.path, sealer: l.sealer, os: lan}
				if err := reopened.Restore(t.Context()); err != nil || b.current[k] != expected {
					t.Fatalf("restore after restart: %v got %+v, want %+v", err, b.current[k], expected)
				}
			})
		}
	}
}
