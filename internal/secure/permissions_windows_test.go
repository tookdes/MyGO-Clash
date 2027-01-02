package secure

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestPrivateFileDACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"first", "replace"} {
		if err := WriteFileAtomic(path, []byte(b), 0600); err != nil {
			t.Fatal(err)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != b {
			t.Fatalf("read: %q, %v", data, err)
		}
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		// SDDL renders the built-in Administrator as LA on hosted Windows.
		// Compare the actual trustees, not their localized/abbreviated text.
		control, _, err := sd.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("unprotected private file: %s (%v)", sd, err)
		}
		acl, _, err := sd.DACL()
		if err != nil || acl == nil || acl.AceCount != 2 {
			t.Fatalf("expected exactly two grants: %s (%v)", sd, err)
		}
		const fileAllAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
		var haveSystem, haveUser bool
		for i := uint32(0); i < 2; i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(acl, i, &ace); err != nil {
				t.Fatal(err)
			}
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 || ace.Mask != fileAllAccess {
				t.Fatalf("unexpected grant: %s", sd)
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			switch {
			case system.Equals(sid) && !haveSystem:
				haveSystem = true
			case user.User.Sid.Equals(sid) && !haveUser:
				haveUser = true
			default:
				t.Fatalf("unexpected or duplicate trustee: %s", sd)
			}
		}
	}
}
