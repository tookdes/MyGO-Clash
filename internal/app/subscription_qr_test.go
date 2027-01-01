package app

import (
	"encoding/binary"
	"hash/crc32"
	"strings"
	"testing"

	"rsc.io/qr"
)

func TestSubscriptionQRRejectsOversizedImageBeforeDecode(t *testing.T) {
	code, err := qr.Encode("https://example.invalid/sub", qr.M)
	if err != nil {
		t.Fatal(err)
	}
	// Only the PNG header is present. DecodeConfig must reject its pixel
	// budget before image.Decode tries to allocate or read any pixels.
	header := code.PNG()[:33]
	binary.BigEndian.PutUint32(header[16:], 8192)
	binary.BigEndian.PutUint32(header[20:], 8192)
	binary.BigEndian.PutUint32(header[29:], crc32.ChecksumIEEE(header[12:29]))
	if _, err := decodeQRCode(header); err == nil || !strings.Contains(err.Error(), "pixel limit") {
		t.Fatalf("oversized image: %v", err)
	}
}
