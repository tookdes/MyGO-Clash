package webrtc

import (
	"errors"
	"maps"
	"testing"

	"golang.org/x/sys/windows/registry"
)

type fakePolicy struct {
	value  string
	denied bool
}

func (k *fakePolicy) GetStringValue(string) (string, uint32, error) {
	if k.value == "" {
		return "", 0, registry.ErrNotExist
	}
	return k.value, registry.SZ, nil
}
func (k *fakePolicy) SetStringValue(_ string, v string) error { k.value = v; return nil }
func (k *fakePolicy) DeleteValue(string) error {
	if k.denied {
		return errors.New("denied")
	}
	k.value = ""
	return nil
}

func TestPolicyRecoveryJournal(t *testing.T) {
	b := browsers[0]
	id := b.policy + `\` + b.name
	for _, old := range []string{"", string(PublicOnly)} {
		k := &fakePolicy{value: old}
		set := map[string]string{}
		if old != "" {
			set[id] = old
		}
		var saved map[string]string
		if err := applyValue(k, b, ProxiedOnly, set, func() error {
			if k.value != old {
				t.Fatal("registry changed before journal")
			}
			saved = maps.Clone(set)
			return nil
		}); err != nil || k.value != string(ProxiedOnly) {
			t.Fatal(err, k)
		}
		for _, actual := range []string{old, string(ProxiedOnly), "external"} {
			k.value = actual
			journal := maps.Clone(saved)
			if err := applyValue(k, b, Unset, journal, nil); err != nil || len(journal) != 0 {
				t.Fatal(err, journal)
			}
			if actual == "external" && k.value != actual || actual != "external" && k.value != "" {
				t.Fatalf("%q restored as %q", actual, k.value)
			}
		}
	}
}

func TestPolicyRecoveryPreservesOtherOwners(t *testing.T) {
	b := browsers[0]
	id := b.policy + `\` + b.name
	k := &fakePolicy{value: string(ProxiedOnly)}
	set := map[string]string{}
	if err := applyValue(k, b, Unset, set, nil); err != nil || k.value == "" {
		t.Fatal("removed another owner's policy")
	}
	set[id] = k.value
	k.denied = true
	if err := applyValue(k, b, Unset, set, nil); err == nil || set[id] != k.value {
		t.Fatal("lost failed restoration")
	}
	if err := applyValue(k, b, PublicOnly, set, func() error { return errors.New("disk full") }); err == nil || k.value != string(ProxiedOnly) || len(set) != 1 {
		t.Fatal("changed without a journal")
	}
	if err := applyValue(k, b, PublicOnly, set, func() error { k.value = "admin"; return nil }); err != nil || k.value != "admin" || len(set) != 0 {
		t.Fatal("overwrote an external change")
	}
}
