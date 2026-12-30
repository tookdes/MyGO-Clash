package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/egoist/mygo"

	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/sysproxy"
	"github.com/mygo-clash/mygo-clash/internal/webrtc"
)

// RestoreNetwork is the per-user Windows uninstaller's last recovery pass.
// Never create a key, start a core or load a profile to do this. Fail closed:
// the uninstaller must preserve both the app and its data on any error.
func RestoreNetwork() error {
	if runtime.GOOS != "windows" || !mygo.App.RequestSingleInstanceLock() {
		return errors.New("network recovery requires the Windows app to be closed")
	}
	dir, err := mygo.App.Path(mygo.PathUserData)
	if err != nil {
		return err
	}
	return restoreNetwork(dir, webrtc.Apply, func() error {
		kr := secure.DefaultKeyring(mygo.App.Name(), dir)
		key, err := kr.Get("master-key")
		if err != nil && kr.Secure() {
			kr = secure.FileKeyring(dir)
			key, err = kr.Get("master-key")
		}
		if err != nil {
			return fmt.Errorf("read proxy recovery key: %w", err)
		}
		sealer, err := secure.NewSealer(key, kr)
		if err != nil {
			return err
		}
		return sysproxy.NewLease(dir, sealer).Set(sysproxy.Proxy{})
	})
}

func restoreNetwork(dir string, policy func(webrtc.Handling, string) error, proxy func() error) error {
	browserErr := policy(webrtc.Unset, filepath.Join(dir, "webrtc-policy.json"))
	_, err := os.Stat(filepath.Join(dir, "system-proxy.bin"))
	if errors.Is(err, os.ErrNotExist) {
		return browserErr
	}
	if err == nil {
		err = proxy()
	}
	return errors.Join(browserErr, err)
}
