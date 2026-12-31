package easynet

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	easyTierMirrorEnv = "EASYTIER_MIRROR"
	maxArchiveBytes   = 96 << 20
	maxBinaryBytes    = 64 << 20
)

type easyTierAsset struct {
	zip, core, cli, digest string
	dlls                   []string
}

// Pin the checksums from the upstream v2.7.2 SHA256SUMS in the app. A mirror
// must never be able to supply both a privileged executable and its checksum.
var easyTierReleases = map[string]string{
	"macos-aarch64":  "03f862277038030a58b875c2d091a3933727669bc1ad1ec77dda90bd15ccf9ab",
	"macos-x86_64":   "e9b7faff2c159d5a50d4a14c276f9115931d368df1950e717bca9895276f4797",
	"linux-aarch64":  "61e122eb92a778f8128629ebf4e606ba9f16adf1ca734e0b8a120cef0cd22234",
	"linux-x86_64":   "5778924eea15fc83f5019cbc26f578bb7d20e9e597c9306244d3561304b1329f",
	"windows-arm64":  "f6e7ccc25da79bcf8ee187625016cd0683795f06ee29c47231cc40a4e1ef6370",
	"windows-x86_64": "db80fa6721df18cd2a11df9a9ee5061fc39d6ce2ffca005f213eb2b5d9c8bc95",
}

func easyTierAssets() (easyTierAsset, bool) { return releaseFor(runtime.GOOS, runtime.GOARCH) }

func releaseFor(platform, arch string) (easyTierAsset, bool) {
	if platform == "darwin" {
		platform = "macos"
	}
	switch arch {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		if platform != "windows" {
			arch = "aarch64"
		}
	default:
		return easyTierAsset{}, false
	}
	key := platform + "-" + arch
	digest, ok := easyTierReleases[key]
	if !ok {
		return easyTierAsset{}, false
	}
	a := easyTierAsset{zip: "easytier-" + key, core: "easytier-core", cli: "easytier-cli", digest: digest}
	if platform == "windows" {
		a.core += ".exe"
		a.cli += ".exe"
		a.dlls = []string{"wintun.dll", "Packet.dll"}
	}
	return a, true
}

func (a easyTierAsset) files() []string {
	return append([]string{a.core, a.cli}, a.dlls...)
}

func (a easyTierAsset) archiveName() string { return a.zip + "-" + easyTierVersion + ".zip" }

// Only the upstream archive digest is pinned. Retain that archive as the
// offline trust source, never a locally writable manifest of file hashes.
// Parse the very bytes we hashed, not a second open of the cache path.
func (a easyTierAsset) verifiedArchive(path string) (*zip.Reader, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxArchiveBytes {
		return nil, errors.New("invalid EasyTier archive")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data := make([]byte, fi.Size())
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != a.digest {
		return nil, errors.New("EasyTier archive SHA-256 mismatch")
	}
	return zip.NewReader(bytes.NewReader(data), int64(len(data)))
}

func (a easyTierAsset) verifyInstalled(dir string, r *zip.Reader) error {
	return walkBinaries(r, a, func(z *zip.File, name string) error {
		path := filepath.Join(dir, name)
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || uint64(fi.Size()) != z.UncompressedSize64 || (runtime.GOOS != "windows" && (name == a.core || name == a.cli) && fi.Mode()&0111 == 0) {
			return fmt.Errorf("invalid EasyTier file %s", name)
		}
		ref, err := z.Open()
		if err != nil {
			return err
		}
		defer ref.Close()
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		want, got := sha256.New(), sha256.New()
		if _, err = io.Copy(want, ref); err != nil {
			return err
		}
		if _, err = io.Copy(got, io.LimitReader(file, maxBinaryBytes+1)); err != nil {
			return err
		}
		if !bytes.Equal(want.Sum(nil), got.Sum(nil)) {
			return fmt.Errorf("EasyTier %s SHA-256 mismatch", name)
		}
		return nil
	})
}

func (e *External) ensureBinaries(ctx context.Context) (core, cli string, err error) {
	asset, ok := easyTierAssets()
	if !ok {
		return "", "", fmt.Errorf("EasyTier core: no official build for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	dir := filepath.Join(e.home, "bin")
	if fi, err := os.Lstat(dir); err == nil && !fi.IsDir() {
		return "", "", errors.New("invalid EasyTier binary directory")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "", err
	}
	archive := filepath.Join(dir, asset.archiveName())
	r, err := asset.verifiedArchive(archive)
	if errors.Is(err, os.ErrNotExist) {
		// Legacy installs contain only loose binaries: fetch the pinned
		// archive once instead of trusting those files on first use.
		if err := asset.install(ctx, dir, int(e.mixedPort.Load())); err != nil {
			return "", "", err
		}
		r, err = asset.verifiedArchive(archive)
	}
	if err != nil {
		return "", "", err
	}
	if err := asset.verifyInstalled(dir, r); err != nil {
		return "", "", err
	}
	return filepath.Join(dir, asset.core), filepath.Join(dir, asset.cli), nil
}

func (a easyTierAsset) install(ctx context.Context, dir string, mixed int) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(dir, ".easytier-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	file := a.archiveName()
	archive := filepath.Join(stage, file)
	if err := downloadRelease(ctx, file, archive, a.digest, mixed); err != nil {
		return fmt.Errorf("download %s: %w", file, err)
	}
	if err := extractBinaries(archive, stage, a); err != nil {
		return err
	}
	// Validate the complete allowlist before replacing any working file.
	for _, name := range a.files() {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return os.Rename(archive, filepath.Join(dir, file))
}

func downloadRelease(ctx context.Context, name, dst, digest string, mixed int) error {
	if base := strings.TrimSpace(os.Getenv(easyTierMirrorEnv)); base != "" {
		// An explicit override is exclusive, including for offline deployments.
		return fetchRelease(ctx, strings.TrimRight(base, "/")+"/"+name, dst, digest, nil)
	}
	upstream := "https://github.com/EasyTier/EasyTier/releases/download/" + easyTierVersion + "/" + name
	var errs []error
	if mixed > 0 && mixed <= 65535 {
		proxy := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", mixed)}
		if err := fetchRelease(ctx, upstream, dst, digest, proxy); err == nil {
			return nil
		} else {
			errs = append(errs, fmt.Errorf("proxy: %w", err))
		}
	}
	for _, raw := range []string{upstream, "https://gh-proxy.org/" + upstream} {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := fetchRelease(ctx, raw, dst, digest, nil); err == nil {
			return nil
		} else {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func fetchRelease(ctx context.Context, raw, dst, digest string, proxy *url.URL) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return errors.New("invalid EasyTier download URL")
	}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true,
		DialContext:         (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 15 * time.Second}
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // custom mirror URLs can contain credentials
		}
		return fmt.Errorf("%s: %w", req.URL.Hostname(), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %s", req.URL.Hostname(), resp.Status)
	}
	if resp.ContentLength > maxArchiveBytes {
		return errors.New("EasyTier archive exceeds size limit")
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxArchiveBytes+1))
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if n > maxArchiveBytes {
		return errors.New("EasyTier archive exceeds size limit")
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("EasyTier archive SHA-256 mismatch")
	}
	return nil
}

// Extract exactly the pinned package's expected files. Neither paths nor
// executables outside the release directory are taken from the archive.
func extractBinaries(archive, dir string, asset easyTierAsset) error {
	r, err := asset.verifiedArchive(archive)
	if err != nil {
		return err
	}
	return walkBinaries(r, asset, func(f *zip.File, name string) error {
		return copyZipFile(f, filepath.Join(dir, name))
	})
}

func walkBinaries(r *zip.Reader, asset easyTierAsset, visit func(*zip.File, string) error) error {
	for _, name := range asset.files() {
		var match *zip.File
		for _, f := range r.File {
			if f.Name == asset.zip+"/"+name {
				if match != nil {
					return fmt.Errorf("duplicate %s in EasyTier archive", name)
				}
				match = f
			}
		}
		if match == nil || !match.Mode().IsRegular() || match.UncompressedSize64 == 0 || match.UncompressedSize64 > maxBinaryBytes {
			return fmt.Errorf("missing or invalid %s in EasyTier archive", name)
		}
		if err := visit(match, name); err != nil {
			return err
		}
	}
	return nil
}

func copyZipFile(f *zip.File, dst string) error {
	r, err := f.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(r, maxBinaryBytes+1))
	return errors.Join(err, out.Close())
}
