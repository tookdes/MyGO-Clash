// Package geocheck validates the exact files the embedded core will open.
package geocheck

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/metacubex/mihomo/component/geodata"
	_ "github.com/metacubex/mihomo/component/geodata/standard"
	"github.com/oschwald/maxminddb-golang"
)

const MaxBytes = 128 << 20

// Invalid marks bad content. An I/O, access or mapping failure must never be
// treated as permission to replace a database.
var Invalid = errors.New("invalid geo database")

func Check(path, key string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %s", path)
	}
	if fi.Size() < 64 {
		return fmt.Errorf("%w: only %d bytes", Invalid, fi.Size())
	}
	if fi.Size() > MaxBytes {
		return fmt.Errorf("database exceeds %d bytes", MaxBytes)
	}
	if key == "mmdb" || key == "asn" {
		r, err := maxminddb.Open(path)
		if err != nil {
			var bad maxminddb.InvalidDatabaseError
			if errors.As(err, &bad) {
				return fmt.Errorf("%w: %w", Invalid, err)
			}
			return fmt.Errorf("maxminddb.Open: %w", err)
		}
		defer r.Close()
		kind := strings.ToLower(r.Metadata.DatabaseType)
		if kind == "" || r.Metadata.NodeCount == 0 || (key == "asn" && !strings.Contains(kind, "asn") && !strings.Contains(kind, "isp")) || (key == "mmdb" && strings.Contains(kind, "asn")) {
			return fmt.Errorf("%w: unexpected %s type %q", Invalid, key, kind)
		}
		if _, err := r.LookupOffset(net.IPv4(1, 1, 1, 1)); err != nil {
			return fmt.Errorf("%w: lookup: %w", Invalid, err)
		}
		return nil
	}
	loader, err := geodata.GetGeoDataLoader("standard")
	if err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	switch key {
	case "geoip":
		_, err = loader.LoadIPByBytes(b, "cn")
	case "geosite":
		_, err = loader.LoadSiteByBytes(b, "cn")
	default:
		return fmt.Errorf("unknown geo file %q", key)
	}
	if err != nil {
		return fmt.Errorf("%w: %s: %w", Invalid, key, err)
	}
	return nil
}
