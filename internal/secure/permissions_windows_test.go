package secure

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestPrivateFileDACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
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
		acl := sd.String()
		if !strings.HasPrefix(acl, "D:P") || strings.Count(acl, "(") != 2 || !strings.Contains(acl, "(A;;FA;;;SY)") || !strings.Contains(acl, "(A;;FA;;;"+user.User.Sid.String()+")") {
			t.Fatalf("unexpected private file ACL: %s", acl)
		}
	}
}
