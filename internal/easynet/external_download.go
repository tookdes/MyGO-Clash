package easynet

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// easyTierMirror overrides the download origin, for networks where GitHub
// releases are slow or blocked.
const easyTierMirrorEnv = "EASYTIER_MIRROR"

// easyTierAssets maps the running platform to the upstream release bundle.
type easyTierAsset struct {
	zip  string // the release asset without .zip
	core string // the binary name inside the zip
	cli  string
}

func easyTierAssets() (easyTierAsset, bool) {
	switch runtime.GOOS {
	case "darwin":
		switch runtime.GOARCH {
		case "arm64":
			return easyTierAsset{"easytier-macos-aarch64", "easytier-core", "easytier-cli"}, true
		case "amd64":
			return easyTierAsset{"easytier-macos-x86_64", "easytier-core", "easytier-cli"}, true
		}
	case "windows":
		switch runtime.GOARCH {
		case "amd64":
			return easyTierAsset{"easytier-windows-x86_64", "easytier-core.exe", "easytier-cli.exe"}, true
		case "arm64":
			return easyTierAsset{"easytier-windows-arm64", "easytier-core.exe", "easytier-cli.exe"}, true
		}
	}
	return easyTierAsset{}, false
}

// ensureBinaries returns the paths of easytier-core and easytier-cli,
// downloading them on first use and verifying their SHA-256.
func (e *External) ensureBinaries(ctx context.Context) (core, cli string, err error) {
	asset, ok := easyTierAssets()
	if !ok {
		return "", "", fmt.Errorf("EasyTier core: no official build for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	binDir := filepath.Join(e.home, "bin")
	core = filepath.Join(binDir, asset.core)
	cli = filepath.Join(binDir, asset.cli)
	if isExecutable(core) && isExecutable(cli) {
		return core, cli, nil
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", "", err
	}
	zipName := asset.zip + "-" + easyTierVersion + ".zip"
	base := os.Getenv(easyTierMirrorEnv)
	if base == "" {
		base = "https://github.com/EasyTier/EasyTier/releases/download/" + easyTierVersion + "/"
	}
	zipPath := filepath.Join(binDir, zipName)
	if err := downloadFile(ctx, base+zipName, zipPath); err != nil {
		return "", "", fmt.Errorf("download %s: %w", zipName, err)
	}
	if err := verifySHA256(ctx, base, zipName, zipPath); err != nil {
		_ = os.Remove(zipPath)
		return "", "", err
	}
	if err := extractBinaries(zipPath, binDir, asset); err != nil {
		return "", "", err
	}
	_ = os.Remove(zipPath)
	if !isExecutable(core) || !isExecutable(cli) {
		return "", "", fmt.Errorf("EasyTier core: extracted binaries are missing")
	}
	return core, cli, nil
}

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	if runtime.GOOS != "windows" && fi.Mode()&0o111 == 0 {
		return false
	}
	return fi.Size() > 0
}

// verifySHA256 checks the bundle against the release's SHA256SUMS.
func verifySHA256(ctx context.Context, base, zipName, zipPath string) error {
	body, err := readURL(ctx, base+"SHA256SUMS")
	if err != nil {
		return fmt.Errorf("download SHA256SUMS: %w", err)
	}
	want := ""
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == zipName {
			want = strings.ToLower(fields[0])
			break
		}
	}
	if want == "" {
		return fmt.Errorf("SHA256SUMS has no entry for %s", zipName)
	}
	sum, err := hashFile(zipPath)
	if err != nil {
		return err
	}
	if sum != want {
		return fmt.Errorf("SHA-256 mismatch for %s: got %s want %s", zipName, sum, want)
	}
	return nil
}

// extractBinaries pulls easytier-core and easytier-cli out of the zip.
func extractBinaries(zipPath, binDir string, asset easyTierAsset) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()
	found := map[string]bool{}
	for _, f := range r.File {
		base := filepath.Base(f.Name)
		if base != asset.core && base != asset.cli {
			continue
		}
		dst := filepath.Join(binDir, base)
		if err := copyZipFile(f, dst); err != nil {
			return err
		}
		found[base] = true
	}
	if !found[asset.core] || !found[asset.cli] {
		return fmt.Errorf("release zip lacks %s or %s", asset.core, asset.cli)
	}
	return nil
}

func copyZipFile(f *zip.File, dst string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, rc); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func downloadFile(ctx context.Context, url, path string) error {
	body, err := readURL(ctx, url)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, body, 0o644)
}

func readURL(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
