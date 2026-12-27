package secure

import (
	"os"

	"golang.org/x/sys/windows"
)

// Unix permission bits only control the read-only attribute on Windows.
// Replace any inherited grants before writing a private file, including
// when the parent is a shared directory. The rename stays on this volume.
func protectTemp(path string, mode os.FileMode) error {
	if mode.Perm() != 0600 {
		return nil
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
