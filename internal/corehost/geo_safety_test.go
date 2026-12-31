package corehost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/metacubex/http/httptest"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/geocheck"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestPlanGeoDependencies(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want map[string]bool
	}{
		{"unrelated text", `
# IP-ASN,123,DIRECT
proxies:
  - name: 'GEOIP,CN'
proxy-groups:
  - name: 'GEOSITE:private'
geox-url:
  asn: https://example.invalid/GeoLite2-ASN.mmdb
rules:
  - MATCH,GEOIP
`, nil},
		{"dns policies", `
dns:
  enable: true
  nameserver-policy:
    'geosite:cn': 1.1.1.1
  fallback: [8.8.8.8]
`, map[string]bool{"geosite": true, "mmdb": true}},
		{"explicit fallback filter", `
dns:
  enable: true
  fallback: [8.8.8.8]
  fallback-filter:
    geoip: false
    geosite: [private]
`, map[string]bool{"geosite": true}},
		{"nested logical rules", `
geodata-mode: true
sub-rules:
  nested:
    - AND,((SRC-IP-ASN,123),(OR,((GEOIP,CN),(GEOSITE,private)))),DIRECT
`, map[string]bool{"geoip": true, "asn": true, "geosite": true}},
		{"domain and ip lists cannot require ASN", `
rule-providers:
  sites: {type: http, behavior: domain}
  nets: {type: file, behavior: ipcidr}
  simple: {type: inline, behavior: classical, payload: ['DOMAIN,example.org']}
`, nil},
		{"opaque provider may need ASN", `
rule-providers:
  external: {type: file, behavior: classical}
`, map[string]bool{"asn": false, "mmdb": false, "geosite": false}},
		{"classical preseed does not downgrade required files", `
rules:
  - IP-ASN,123,DIRECT
rule-providers:
  external: {type: http, behavior: classical}
  local:
    type: inline
    behavior: classical
    payload: ['GEOSITE,private']
`, map[string]bool{"asn": true, "mmdb": false, "geosite": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := yamlx.Parse([]byte(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			if got := planGeo(cfg).need; !maps.Equal(got, tc.want) {
				t.Fatalf("need = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDatabasePathRejectsEmpty(t *testing.T) {
	f := geoFile{key: "asn", path: func() string { return "" }}
	if path, err := databasePath(f); err == nil || path != "" {
		t.Fatalf("empty path resolved to %q, err = %v", path, err)
	}
}

func TestEnsureGeoPreservesUnusableFiles(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // No network even if a required file needs a replacement.
	f := geoFile{key: "asn", name: "not-embedded.mmdb"}
	var store geoStore
	dir := t.TempDir()
	if err := store.ensure(ctx, f, dir, "", true); err == nil || errors.Is(err, geocheck.Invalid) || errors.Is(err, context.Canceled) {
		t.Fatalf("non-regular path should fail before attempting replacement: %v", err)
	}
	path := filepath.Join(dir, "ASN.mmdb")
	old := []byte("damaged but recoverable")
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	for _, required := range []bool{false, true} {
		err := store.ensure(ctx, f, path, "", required)
		if !errors.Is(err, geocheck.Invalid) || errors.Is(err, context.Canceled) != required {
			t.Fatalf("required = %t, err = %v", required, err)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, old) {
			t.Fatalf("original changed: %q, %v", got, err)
		}
	}
}

func TestPlaceRejectsBadReplacement(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  io.Reader
		want error
	}{
		{"invalid database", strings.NewReader(strings.Repeat("x", 128)), geocheck.Invalid},
		{"interrupted copy", io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF)), io.ErrUnexpectedEOF},
		{"permission denied", iotest.ErrReader(os.ErrPermission), os.ErrPermission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "ASN.mmdb")
			old := []byte("original database")
			if err := os.WriteFile(path, old, 0600); err != nil {
				t.Fatal(err)
			}
			if err := place(t.Context(), path, tc.src, "asn"); !errors.Is(err, tc.want) {
				t.Fatalf("place: %v, want %v", err, tc.want)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, old) {
				t.Fatalf("original changed: %q, %v", got, err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatalf("temporary file cleanup: %v, %v", entries, err)
			}
		})
	}
}

func TestHealthDuringGeoApply(t *testing.T) {
	h := &host{hash: "last-good", appliedAt: time.Unix(123, 0)}
	h.applyMu.Lock()
	defer h.applyMu.Unlock()
	h.setStage("geo")
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/mygo/health", nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.health(w, r)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("health blocked on applyMu")
	}
	var got coreapi.Health
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || got.Stage != "geo" || got.ConfigHash != h.hash || !got.AppliedAt.Equal(h.appliedAt) {
		t.Fatalf("health during apply: HTTP %d, %+v", w.Code, got)
	}
}
