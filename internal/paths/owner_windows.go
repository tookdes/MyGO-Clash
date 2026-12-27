//go:build windows

package paths

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows has no Unix UID or mode bits. Never accept a Unix fallback.
func ownedByMe(os.FileInfo) bool { return false }

func controlDir(data, slug string) (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	sid := user.User.Sid
	local, _ := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	return chooseControlDir([]string{local, os.TempDir()}, data, slug, sid.String(), func(dir string) error {
		return privateWindowsDir(dir, sid)
	})
}

func chooseControlDir(roots []string, data, slug, user string, ensure func(string) error) (string, error) {
	sum := sha256.Sum256([]byte(user + "\x00" + slug + "\x00" + strings.ToLower(filepath.Clean(data))))
	name := fmt.Sprintf("mg-%x", sum[:10])
	var lastErr error
	for _, root := range roots {
		if !filepath.IsAbs(root) {
			continue
		}
		dir := filepath.Join(root, name)
		if len(filepath.Join(dir, "control.sock")) > maxSocketPath {
			continue
		}
		if err := ensure(dir); err != nil {
			lastErr = err
			continue
		}
		return dir, nil
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("no short private Windows control socket path")
}

// Apply a protected, user-only ACL at creation, not after exposing a
// directory in a potentially shared TEMP. Verify existing directories too.
func privateWindowsDir(dir string, sid *windows.SID) error {
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	id := sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + id + "D:P(A;OICI;FA;;;" + id + ")")
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(path, &sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	h, err := windows.CreateFile(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return fmt.Errorf("not a plain directory: %s", dir)
	}
	actual, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := actual.Owner()
	if err != nil || owner == nil || !sid.Equals(owner) {
		return fmt.Errorf("not the owner of %s", dir)
	}
	control, _, err := actual.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("unprotected permissions on %s", dir)
	}
	acl, _, err := actual.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return fmt.Errorf("not a private directory: %s", dir)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil {
		return err
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !sid.Equals((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
		return fmt.Errorf("unexpected permissions on %s", dir)
	}
	return nil
}
