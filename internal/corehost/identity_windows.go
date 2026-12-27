package corehost

import "golang.org/x/sys/windows"

func processIdentity() string {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "SID unavailable"
	}
	return "sid=" + user.User.Sid.String()
}
