package app

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// Only this device-local file can override the application-owned Geo URLs.
// It is not a profile, a synced extension or part of a settings backup. Read
// after all scripts have finished, and don't expose URLs in the display YAML.
func applyLocalGeoSources(dir string, core *yamlx.Map) error {
	if dir == "" {
		return nil
	}
	const name = "geox-url.local.yaml"
	const limit = 16 << 10
	path := filepath.Join(dir, name)
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() > limit {
		return errors.New(name + ": expected a small regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(fi, opened) {
		return errors.New(name + ": file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return errors.New(name + ": cannot read Geo sources")
	}
	cfg, err := yamlx.Parse(data)
	if err != nil {
		return errors.New(name + ": invalid YAML mapping")
	}
	for _, key := range cfg.Keys() {
		switch key {
		case "asn", "geoip", "mmdb", "geosite":
		default:
			return errors.New(name + ": expected asn, geoip, mmdb or geosite")
		}
		raw, _ := cfg.Value(key).(string)
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(raw, "\\\r\n\t ") {
			return fmt.Errorf("%s: %s needs an HTTPS URL without user information", name, key)
		}
	}
	for _, key := range cfg.Keys() {
		core.EnsureMap("geox-url").Set(key, cfg.Value(key))
	}
	return nil
}
