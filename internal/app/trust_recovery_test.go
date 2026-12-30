package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/service"
	"github.com/mygo-clash/mygo-clash/internal/webrtc"
)

func TestUninstallRecoveryPreservesFailedLeases(t *testing.T) {
	dir := t.TempDir()
	browserErr, proxyErr := errors.New("policy denied"), errors.New("proxy denied")
	policy := func(h webrtc.Handling, path string) error {
		if h != webrtc.Unset || path != filepath.Join(dir, "webrtc-policy.json") {
			t.Fatal(h, path)
		}
		return browserErr
	}
	proxy := func() error { return proxyErr }
	if err := restoreNetwork(dir, policy, proxy); !errors.Is(err, browserErr) || errors.Is(err, proxyErr) {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "system-proxy.bin")
	if err := os.WriteFile(path, []byte("backup"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := restoreNetwork(dir, policy, proxy); !errors.Is(err, browserErr) || !errors.Is(err, proxyErr) {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "backup" {
		t.Fatal(err)
	}
	installer, err := os.ReadFile("../../packaging/windows/installer.nsi")
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(installer), `Section "Uninstall"`)
	before, after, found := strings.Cut(body, ` restore-network`)
	if !ok || !found || !strings.Contains(before, "Call un.EnsureAppClosed") || strings.Contains(before, "RMDir /r") || strings.Index(after, "Abort") < 0 || strings.Index(after, "Abort") > strings.Index(after, "RMDir /r") {
		t.Fatal("installer must stop before deleting recovery files")
	}
}

func TestForkUpdateChannel(t *testing.T) {
	oldPage, oldAPI, oldKey := ReleasesURL, releasesAPI, service.UpdateKey
	t.Cleanup(func() { ReleasesURL, releasesAPI, service.UpdateKey = oldPage, oldAPI, oldKey })
	data, err := os.ReadFile("../../mygo.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = ConfigureUpdates(data, false); err != nil {
		t.Fatal(err)
	}
	if ReleasesURL != "https://github.com/tookdes/MyGO-Clash/releases" || releasesAPI != "https://api.github.com/repos/tookdes/MyGO-Clash/releases" || service.UpdateKey != "YoSB66dWIxN+8+WqhH4qxzeYOWSTpRQ1NaW39aJDC/g=" {
		t.Fatal("unexpected fork channel or signing key")
	}
	st := service.Status{Updates: true, UpdateKey: service.UpdateKey, Revision: service.Revision}
	if !compatibleService(st, service.UpdateKey) || compatibleService(st, "other") {
		t.Fatal("incorrect service trust")
	}
	st.UpdateKey = ""
	if compatibleService(st, service.UpdateKey) {
		t.Fatal("accepted legacy channel")
	}
	base := ReleasesURL + "/download/v1.0.0/"
	if !releaseAsset(base, base+"mygo-clash-1.0.0-amd64.zip") {
		t.Fatal("valid archive rejected")
	}
	for _, bad := range []string{"https://example.org/any", base + "..", base + "%2f", base + "..%5cfile", base + "x?url=y", base + "x#z", base, base + "other/file"} {
		if releaseAsset(base, bad) {
			t.Error(bad)
		}
	}
	if err = ConfigureUpdates(data, true); err != nil || service.UpdateKey != "" {
		t.Fatal("development service must not self-update", err)
	}
	for _, bad := range []string{"{", `{"updates":{}}`, strings.Replace(string(data), "tookdes/MyGO-Clash", "other/repo/path", 1),
		strings.Replace(string(data), `"github":`, `"tagPrefix":"other-","github":`, 1),
		strings.Replace(string(data), `"github":`, `"url":"https://example.org/","github":`, 1)} {
		if ConfigureUpdates([]byte(bad), false) == nil {
			t.Fatal("accepted invalid update config")
		}
	}
}
