package sysproxy

import (
	"context"
	"log"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Registry notifications are hints only: WinINet remains the reader and
// writer, including under policy. Keep polling if observation is unavailable.
func watchProxyChanges(ctx context.Context) <-chan struct{} {
	changes := make(chan struct{}, 1)
	const internetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	go func() {
		if err := notifyLAN(ctx, internetSettings, changes); err != nil && ctx.Err() == nil {
			log.Printf("system proxy: Windows notifications unavailable, using periodic checks: %v", err)
		}
	}()
	return changes
}

func notifyLAN(ctx context.Context, path string, changes chan<- struct{}) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.NOTIFY)
	if err != nil {
		return err
	}
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		key.Close()
		return err
	}
	defer windows.CloseHandle(event)
	defer key.Close() // disarm the pending notification before closing its handle
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = windows.SetEvent(event)
		close(done)
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()
	const flags = windows.REG_NOTIFY_CHANGE_LAST_SET | windows.REG_NOTIFY_THREAD_AGNOSTIC
	for ctx.Err() == nil {
		// Also observe the Connections subkey. Only one registration may
		// be pending on this key, even when several values change at once.
		if err := windows.RegNotifyChangeKeyValue(windows.Handle(key), true, flags, event, true); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		// Signal after arming, including on the first iteration: close
		// the gap between the initial apply and starting the watcher.
		select {
		case changes <- struct{}{}:
		default:
		}
		if _, err := windows.WaitForSingleObject(event, windows.INFINITE); err != nil {
			return err
		}
	}
	return nil
}
