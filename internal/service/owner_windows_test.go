package service

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestServiceSID(t *testing.T) {
	for _, owner := range []string{CurrentOwner(), "S-1-5-18"} {
		if !validOwner(owner) {
			t.Errorf("rejected %q", owner)
		}
	}
	for _, owner := range []string{"", "SY", "S-1-5-018", "S-1-5-4294967296", "S-1-5-18)"} {
		if validOwner(owner) {
			t.Errorf("accepted %q", owner)
		}
	}
	sd, err := windows.SecurityDescriptorFromString(coreSDDL)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsWellKnown(windows.WinLocalSystemSid) {
		t.Fatalf("core owner: %v %v", owner, err)
	}
}

func TestServiceKnownFolders(t *testing.T) {
	want, err := windowsLayout("muse-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("ProgramData", t.TempDir())
	if got := Layout("muse-test"); got != want {
		t.Fatalf("layout changed: %+v", got)
	}
}
