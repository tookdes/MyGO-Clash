//go:build !windows

package service

import "testing"

func TestServiceUID(t *testing.T) {
	for _, owner := range []string{"0", "501", "1000", CurrentOwner()} {
		if !validOwner(owner) {
			t.Errorf("rejected %q", owner)
		}
	}
	for _, owner := range []string{"", "00", "-1", "+1", " 1", "1\n", "4294967295", "4294967296", "1\"\nExecStart="} {
		if validOwner(owner) {
			t.Errorf("accepted %q", owner)
		}
	}
}
