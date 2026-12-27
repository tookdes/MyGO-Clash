package geocheck

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/corehost/geodata"
)

func TestCheckASNErrorClassification(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ASN.mmdb")
	if err := Check(path, "asn"); !errors.Is(err, os.ErrNotExist) || errors.Is(err, Invalid) {
		t.Fatalf("missing database: %v", err)
	}
	if err := Check(dir, "asn"); err == nil || errors.Is(err, Invalid) {
		t.Fatalf("directory is not replaceable bad content: %v", err)
	}
	for _, size := range []int{0, 63, 128} {
		if err := os.WriteFile(path, bytes.Repeat([]byte{0xff}, size), 0600); err != nil {
			t.Fatal(err)
		}
		if err := Check(path, "asn"); !errors.Is(err, Invalid) {
			t.Fatalf("%d bytes of corrupt content: %v", size, err)
		}
	}
}

func TestCheckEmbeddedASN(t *testing.T) {
	data, ok := geodata.Read("GeoLite2-ASN.mmdb")
	if !ok {
		t.Skip("development build without embedded ASN data")
	}
	path := filepath.Join(t.TempDir(), "ASN.mmdb")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := Check(path, "asn"); err != nil {
		t.Fatalf("embedded ASN: %v", err)
	}
	if err := Check(path, "mmdb"); !errors.Is(err, Invalid) {
		t.Fatalf("ASN accepted as a country database: %v", err)
	}
	if err := os.Truncate(path, int64(len(data)/2)); err != nil {
		t.Fatal(err)
	}
	if err := Check(path, "asn"); !errors.Is(err, Invalid) {
		t.Fatalf("truncated ASN: %v", err)
	}
}
