package diag

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Winsock and Win32 return native values, not Go's synthetic POSIX errno.
func platformErrno(err error) string {
	switch {
	case errors.Is(err, windows.WSAEADDRINUSE):
		return "EADDRINUSE"
	case errors.Is(err, windows.WSAECONNREFUSED):
		return "ECONNREFUSED"
	case errors.Is(err, windows.WSAETIMEDOUT):
		return "ETIMEDOUT"
	case errors.Is(err, windows.ERROR_SHARING_VIOLATION), errors.Is(err, windows.ERROR_LOCK_VIOLATION):
		return "EBUSY"
	}
	return ""
}
