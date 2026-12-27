package app

import (
	"context"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWiFiCommandHidden(t *testing.T) {
	cmd := wifiCommand(context.Background(), `C:\mock`)
	if cmd.Path != `C:\mock\netsh.exe` || cmd.SysProcAttr == nil || !cmd.SysProcAttr.HideWindow || cmd.SysProcAttr.CreationFlags&windows.CREATE_NO_WINDOW == 0 || cmd.WaitDelay <= 0 || cmd.Cancel == nil {
		t.Fatal("expected a hidden, cancellable netsh command")
	}
}
