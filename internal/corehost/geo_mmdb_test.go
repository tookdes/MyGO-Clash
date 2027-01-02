package corehost

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/oschwald/maxminddb-golang"

	"github.com/mygo-clash/mygo-clash/internal/easynet"
	"github.com/mygo-clash/mygo-clash/internal/geocheck"
	"github.com/mygo-clash/mygo-clash/internal/tailnet"
)

type testMMDBEntry struct {
	cidr  string
	value any
}

// buildTestMMDB constructs a valid MaxMind DB v2 file (IPv6 tree, 24-bit
// records) containing the given CIDR -> value entries. Values may be string,
// []any, or map[string]any (recursively).
func buildTestMMDB(t testing.TB, entries []testMMDBEntry) []byte {
	t.Helper()

	type node struct {
		left, right int // >=0: child node index, <0: -(dataOffset+1), -1<<30: empty
	}
	const emptyRef = -1 << 30
	nodes := []node{{left: emptyRef, right: emptyRef}}

	var dataBuf bytes.Buffer
	appendData := func(v any) int {
		off := dataBuf.Len()
		encodeMMDBValue(&dataBuf, v)
		return off
	}

	for _, e := range entries {
		_, ipNet, err := net.ParseCIDR(e.cidr)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", e.cidr, err)
		}
		var bits [16]byte
		var prefix int
		if ip4 := ipNet.IP.To4(); ip4 != nil {
			copy(bits[12:], ip4)
			ones, _ := ipNet.Mask.Size()
			prefix = 96 + ones
		} else {
			copy(bits[:], ipNet.IP.To16())
			ones, _ := ipNet.Mask.Size()
			prefix = ones
		}
		off := appendData(e.value)
		ref := -(off + 1)

		cur := 0
		for i := 0; i < prefix; i++ {
			b := (bits[i/8] >> (7 - uint(i%8))) & 1
			isLast := i == prefix-1
			if b == 0 {
				if isLast {
					nodes[cur].left = ref
				} else {
					if nodes[cur].left < 0 {
						next := len(nodes)
						nodes = append(nodes, node{left: emptyRef, right: emptyRef})
						nodes[cur].left = next
					}
					cur = nodes[cur].left
				}
			} else {
				if isLast {
					nodes[cur].right = ref
				} else {
					if nodes[cur].right < 0 {
						next := len(nodes)
						nodes = append(nodes, node{left: emptyRef, right: emptyRef})
						nodes[cur].right = next
					}
					cur = nodes[cur].right
				}
			}
		}
	}

	nodeCount := uint32(len(nodes))
	var out bytes.Buffer
	writeRec := func(ref int) {
		var v uint32
		switch {
		case ref == emptyRef:
			v = nodeCount
		case ref >= 0:
			v = uint32(ref)
		default:
			off := uint32(-(ref + 1))
			v = nodeCount + 16 + off
		}
		out.WriteByte(byte(v >> 16))
		out.WriteByte(byte(v >> 8))
		out.WriteByte(byte(v))
	}
	for _, n := range nodes {
		writeRec(n.left)
		writeRec(n.right)
	}
	// 16-byte data section separator
	out.Write(make([]byte, 16))
	out.Write(dataBuf.Bytes())
	// Metadata marker + metadata map
	out.WriteString("\xAB\xCD\xEFMaxMind.com")
	encodeMMDBMap(&out, []mmdbKV{
		{"binary_format_major_version", uint16(2)},
		{"binary_format_minor_version", uint16(0)},
		{"database_type", "GeoLite2-Country"},
		{"ip_version", uint16(6)},
		{"node_count", nodeCount},
		{"record_size", uint16(24)},
	})
	return out.Bytes()
}

type mmdbKV struct {
	k string
	v any
}

func encodeMMDBControl(buf *bytes.Buffer, typeNum byte, size int) {
	if size >= 29 {
		panic(fmt.Sprintf("test MMDB encoder: size %d >= 29", size))
	}
	buf.WriteByte((typeNum << 5) | byte(size))
}

func encodeMMDBString(buf *bytes.Buffer, s string) {
	encodeMMDBControl(buf, 2, len(s))
	buf.WriteString(s)
}

func encodeMMDBUint(buf *bytes.Buffer, typeNum byte, v uint32) {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], v)
	i := 0
	for i < 4 && raw[i] == 0 {
		i++
	}
	encodeMMDBControl(buf, typeNum, 4-i)
	buf.Write(raw[i:])
}

func encodeMMDBMap(buf *bytes.Buffer, pairs []mmdbKV) {
	encodeMMDBControl(buf, 7, len(pairs))
	for _, p := range pairs {
		encodeMMDBString(buf, p.k)
		encodeMMDBValue(buf, p.v)
	}
}

func encodeMMDBValue(buf *bytes.Buffer, v any) {
	switch x := v.(type) {
	case string:
		encodeMMDBString(buf, x)
	case uint16:
		encodeMMDBUint(buf, 5, uint32(x))
	case uint32:
		encodeMMDBUint(buf, 6, x)
	case []any:
		encodeMMDBControl(buf, 0, len(x))
		buf.WriteByte(4) // extended type 11 (array) = 7 + 4
		for _, elem := range x {
			encodeMMDBValue(buf, elem)
		}
	case map[string]any:
		pairs := make([]mmdbKV, 0, len(x))
		for k, val := range x {
			pairs = append(pairs, mmdbKV{k: k, v: val})
		}
		encodeMMDBMap(buf, pairs)
	default:
		panic(fmt.Sprintf("unsupported test MMDB value type %T", v))
	}
}

func setTestHomeDir(t testing.TB, dir string) {
	t.Helper()
	prev := C.Path.HomeDir()
	C.SetHomeDir(dir)
	geoIPCache.invalidate()
	t.Cleanup(func() {
		C.SetHomeDir(prev)
		geoIPCache.invalidate()
	})
}

func TestLookupCountriesShapesAndEdgeCases(t *testing.T) {
	dir := t.TempDir()
	setTestHomeDir(t, dir)

	db := buildTestMMDB(t, []testMMDBEntry{
		{cidr: "1.1.1.0/24", value: "us"},
		{cidr: "8.8.8.0/24", value: []any{"private", "jp", "us"}},
		{cidr: "9.9.9.0/24", value: map[string]any{"country": map[string]any{"iso_code": "gb"}}},
		{cidr: "2001:4860:4860::/48", value: map[string]any{"country": map[string]any{"iso_code": "de"}}},
		{cidr: "2606:4700:4700::/48", value: "au"},
	})
	mmdbPath := C.Path.MMDB()
	if err := os.WriteFile(mmdbPath, db, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := geocheck.Check(mmdbPath, "mmdb"); err != nil {
		t.Fatalf("test MMDB failed geocheck: %v", err)
	}

	got := lookupCountries([]string{
		"1.1.1.1",
		"8.8.8.8",
		"9.9.9.9",
		"2001:4860:4860::8888",
		"2606:4700:4700::1111",
		"not-an-ip",
		"",
		"192.0.2.1", // not in DB
	})
	want := map[string]string{
		"1.1.1.1":              "US",
		"8.8.8.8":              "JP",
		"9.9.9.9":              "GB",
		"2001:4860:4860::8888": "DE",
		"2606:4700:4700::1111": "AU",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("lookupCountries = %v, want %v", got, want)
	}

	// Verify 512-IP batch cap: index 511 is resolved, index 512 is ignored.
	ips := make([]string, 520)
	for i := range ips {
		ips[i] = fmt.Sprintf("198.51.100.%d", i%256)
	}
	ips[511] = "1.1.1.1"
	ips[512] = "8.8.8.8"
	capped := lookupCountries(ips)
	if capped["1.1.1.1"] != "US" {
		t.Fatalf("expected index 511 to be resolved, got %v", capped)
	}
	if _, ok := capped["8.8.8.8"]; ok {
		t.Fatalf("expected index 512 to be excluded by 512-IP cap, got %v", capped)
	}
}

func TestLookupCountriesReusesCachedReader(t *testing.T) {
	dir := t.TempDir()
	setTestHomeDir(t, dir)

	db := buildTestMMDB(t, []testMMDBEntry{
		{cidr: "1.1.1.0/24", value: "us"},
	})
	if err := os.WriteFile(C.Path.MMDB(), db, 0o600); err != nil {
		t.Fatal(err)
	}

	got1 := lookupCountries([]string{"1.1.1.1"})
	if got1["1.1.1.1"] != "US" {
		t.Fatalf("first lookup = %v", got1)
	}
	geoIPCache.mu.RLock()
	r1 := geoIPCache.reader
	geoIPCache.mu.RUnlock()
	if r1 == nil {
		t.Fatal("expected cached reader after first lookup")
	}

	for i := 0; i < 20; i++ {
		got := lookupCountries([]string{"1.1.1.1"})
		if got["1.1.1.1"] != "US" {
			t.Fatalf("call %d lookup = %v", i, got)
		}
	}
	geoIPCache.mu.RLock()
	r2 := geoIPCache.reader
	geoIPCache.mu.RUnlock()
	if r1 != r2 {
		t.Fatal("expected repeated lookups against unchanged file to reuse the same *maxminddb.Reader")
	}
}

func TestLookupCountriesMissingAndMalformed(t *testing.T) {
	dir := t.TempDir()
	setTestHomeDir(t, dir)

	// Missing file returns empty map cleanly.
	if got := lookupCountries([]string{"1.1.1.1"}); len(got) != 0 {
		t.Fatalf("missing file: got %v, want empty", got)
	}

	// Malformed file returns empty map cleanly.
	if err := os.WriteFile(C.Path.MMDB(), []byte(strings.Repeat("bad", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := lookupCountries([]string{"1.1.1.1"}); len(got) != 0 {
		t.Fatalf("malformed file: got %v, want empty", got)
	}

	// Empty input slice returns empty map.
	if got := lookupCountries(nil); len(got) != 0 {
		t.Fatalf("empty ips: got %v, want empty", got)
	}
}

func TestLookupCountriesReloadsAfterPlace(t *testing.T) {
	dir := t.TempDir()
	setTestHomeDir(t, dir)

	mmdbPath := C.Path.MMDB()
	db1 := buildTestMMDB(t, []testMMDBEntry{
		{cidr: "1.1.1.0/24", value: "us"},
	})
	if err := place(t.Context(), mmdbPath, bytes.NewReader(db1), "mmdb"); err != nil {
		t.Fatalf("initial place: %v", err)
	}
	if got := lookupCountries([]string{"1.1.1.1"}); got["1.1.1.1"] != "US" {
		t.Fatalf("before replacement: got %v, want US", got)
	}
	geoIPCache.mu.RLock()
	r1 := geoIPCache.reader
	geoIPCache.mu.RUnlock()

	db2 := buildTestMMDB(t, []testMMDBEntry{
		{cidr: "1.1.1.0/24", value: "sg"},
	})
	if err := place(t.Context(), mmdbPath, bytes.NewReader(db2), "mmdb"); err != nil {
		t.Fatalf("replacement place: %v", err)
	}
	geoIPCache.mu.RLock()
	invalidated := geoIPCache.reader == nil
	geoIPCache.mu.RUnlock()
	if !invalidated {
		t.Fatal("expected place(..., \"mmdb\") to invalidate cached reader")
	}

	if got := lookupCountries([]string{"1.1.1.1"}); got["1.1.1.1"] != "SG" {
		t.Fatalf("after replacement: got %v, want SG", got)
	}
	geoIPCache.mu.RLock()
	r2 := geoIPCache.reader
	geoIPCache.mu.RUnlock()
	if r2 == nil || r2 == r1 {
		t.Fatal("expected new *maxminddb.Reader after place() replacement")
	}
}

func TestLookupCountriesDetectsExternalModificationAndPathChange(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	setTestHomeDir(t, dir1)

	db1 := buildTestMMDB(t, []testMMDBEntry{{cidr: "1.1.1.0/24", value: "fr"}})
	db2 := buildTestMMDB(t, []testMMDBEntry{{cidr: "1.1.1.0/24", value: "jp"}})
	db3 := buildTestMMDB(t, []testMMDBEntry{{cidr: "1.1.1.0/24", value: "kr"}})

	p1 := C.Path.MMDB()
	if err := os.WriteFile(p1, db1, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := lookupCountries([]string{"1.1.1.1"}); got["1.1.1.1"] != "FR" {
		t.Fatalf("initial: got %v, want FR", got)
	}

	// External replacement in-place with updated mtime.
	if err := os.WriteFile(p1, db2, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(p1, future, future); err != nil {
		t.Fatal(err)
	}
	if got := lookupCountries([]string{"1.1.1.1"}); got["1.1.1.1"] != "JP" {
		t.Fatalf("after external write: got %v, want JP", got)
	}

	// Path change via C.SetHomeDir.
	C.SetHomeDir(dir2)
	if err := os.WriteFile(C.Path.MMDB(), db3, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := lookupCountries([]string{"1.1.1.1"}); got["1.1.1.1"] != "KR" {
		t.Fatalf("after path change: got %v, want KR", got)
	}

	// External deletion clears cache and returns empty map.
	if err := os.Remove(C.Path.MMDB()); err != nil {
		t.Fatal(err)
	}
	if got := lookupCountries([]string{"1.1.1.1"}); len(got) != 0 {
		t.Fatalf("after delete: got %v, want empty", got)
	}
	geoIPCache.mu.RLock()
	cleared := geoIPCache.reader == nil
	geoIPCache.mu.RUnlock()
	if !cleared {
		t.Fatal("expected cache to clear when file is removed")
	}
}

func TestHostDrainClearsMMDBCache(t *testing.T) {
	dir := t.TempDir()
	setTestHomeDir(t, dir)

	db := buildTestMMDB(t, []testMMDBEntry{{cidr: "1.1.1.0/24", value: "us"}})
	if err := os.WriteFile(C.Path.MMDB(), db, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := lookupCountries([]string{"1.1.1.1"}); got["1.1.1.1"] != "US" {
		t.Fatalf("lookup = %v", got)
	}

	h := &host{
		node:  tailnet.NewNode(dir),
		etExt: easynet.NewExternal(dir),
	}
	h.drain()

	geoIPCache.mu.RLock()
	r := geoIPCache.reader
	geoIPCache.mu.RUnlock()
	if r != nil {
		t.Fatal("expected host.drain() to clear cached MMDB reader")
	}
}

func TestLookupCountriesConcurrentReload(t *testing.T) {
	dir := t.TempDir()
	setTestHomeDir(t, dir)

	mmdbPath := C.Path.MMDB()
	dbUS := buildTestMMDB(t, []testMMDBEntry{{cidr: "1.1.1.0/24", value: "us"}})
	dbJP := buildTestMMDB(t, []testMMDBEntry{{cidr: "1.1.1.0/24", value: "jp"}})
	if err := place(t.Context(), mmdbPath, bytes.NewReader(dbUS), "mmdb"); err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	errCh := make(chan error, 8)

	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				got := lookupCountries([]string{"1.1.1.1"})
				if c, ok := got["1.1.1.1"]; ok && c != "US" && c != "JP" {
					select {
					case errCh <- fmt.Errorf("unexpected country %q", c):
					default:
					}
					return
				}
			}
		}()
	}

	for i := 0; i < 20; i++ {
		src := dbJP
		if i%2 == 1 {
			src = dbUS
		}
		if err := place(t.Context(), mmdbPath, bytes.NewReader(src), "mmdb"); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("place #%d: %v", i, err)
		}
	}

	stop.Store(true)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Final place was dbUS (i=19, odd).
	if got := lookupCountries([]string{"1.1.1.1"}); got["1.1.1.1"] != "US" {
		t.Fatalf("final lookup = %v, want US", got)
	}
}

func baselineLookupCountries(ips []string) map[string]string {
	out := make(map[string]string, min(len(ips), 512))
	path := C.Path.MMDB()
	if path == "" || len(ips) == 0 {
		return out
	}
	r, err := maxminddb.Open(path)
	if err != nil {
		return out
	}
	defer r.Close()
	for _, s := range ips[:min(len(ips), 512)] {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		var v any
		if r.Lookup(ip, &v) != nil {
			continue
		}
		var codes []any
		switch rec := v.(type) {
		case string:
			codes = []any{rec}
		case []any:
			codes = rec
		case map[string]any:
			country, _ := rec["country"].(map[string]any)
			codes = []any{country["iso_code"]}
		}
		for _, code := range codes {
			if c, ok := code.(string); ok && len(c) == 2 {
				out[s] = strings.ToUpper(c)
				break
			}
		}
	}
	return out
}

func BenchmarkLookupCountries(b *testing.B) {
	dir := b.TempDir()
	setTestHomeDir(b, dir)

	entries := make([]testMMDBEntry, 0, 64)
	ips64 := make([]string, 0, 64)
	countries := []string{"us", "jp", "de", "gb", "sg", "fr", "au", "ca"}
	for i := 0; i < 64; i++ {
		cidr := fmt.Sprintf("198.18.%d.0/24", i)
		entries = append(entries, testMMDBEntry{cidr: cidr, value: countries[i%len(countries)]})
		ips64 = append(ips64, fmt.Sprintf("198.18.%d.1", i))
	}
	db := buildTestMMDB(b, entries)
	mmdbPath := filepath.Join(dir, filepath.Base(C.Path.MMDB()))
	if err := os.WriteFile(mmdbPath, db, 0o600); err != nil {
		b.Fatal(err)
	}

	for _, batchSize := range []int{16, 64} {
		batch := ips64[:batchSize]
		b.Run(fmt.Sprintf("baseline_open_per_call/ips=%d", batchSize), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if got := baselineLookupCountries(batch); len(got) != batchSize {
					b.Fatalf("got %d results, want %d", len(got), batchSize)
				}
			}
		})
		b.Run(fmt.Sprintf("cached_in_memory/ips=%d", batchSize), func(b *testing.B) {
			// Warm cache once before measuring steady-state repeated calls.
			if got := lookupCountries(batch); len(got) != batchSize {
				b.Fatalf("warm got %d results, want %d", len(got), batchSize)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if got := lookupCountries(batch); len(got) != batchSize {
					b.Fatalf("got %d results, want %d", len(got), batchSize)
				}
			}
		})
	}
}
