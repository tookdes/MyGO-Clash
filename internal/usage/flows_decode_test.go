package usage

import (
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// decodeFlowsLegacy is the original two-pass [][]json.RawMessage decoder,
// kept in tests for differential compatibility verification.
func decodeFlowsLegacy(data []byte) (map[flowKey]Entry, error) {
	var raw struct {
		Rows [][]json.RawMessage `json:"rows"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	m := make(map[flowKey]Entry, len(raw.Rows))
	for _, r := range raw.Rows {
		if len(r) < 9 {
			continue
		}
		var k flowKey
		var e Entry
		var hour int
		strs := []*string{&k.App, &k.Site, &k.Node, &k.Rule, &k.Policy, &k.Country}
		ok := true
		for i, p := range strs {
			if json.Unmarshal(r[i], p) != nil {
				ok = false
			}
		}
		if !ok || json.Unmarshal(r[6], &hour) != nil || json.Unmarshal(r[7], &e.Up) != nil || json.Unmarshal(r[8], &e.Down) != nil {
			continue
		}
		if len(r) > 9 {
			_ = json.Unmarshal(r[9], &e.Conns)
		}
		k.Hour = int8(hour)
		cur := m[k]
		cur.addEntry(e)
		m[k] = cur
	}
	return m, nil
}

func generateTestFlows(numRows int) map[flowKey]Entry {
	countries := []string{"US", "JP", "HK", "SG", "GB", "DE", "LAN", Unknown}
	m := make(map[flowKey]Entry, numRows)
	for i := range numRows {
		siteIdx := i % 400
		hour := int8((i / 400) % 24)
		fk := flowKey{
			App:     fmt.Sprintf("app-%02d", i%12),
			Site:    fmt.Sprintf("site-%03d.example.com", siteIdx),
			Node:    fmt.Sprintf("node-%02d", (i/400)%8),
			Rule:    fmt.Sprintf("DOMAIN-SUFFIX,rule-%02d.com", i%15),
			Policy:  fmt.Sprintf("Policy-%02d", i%4),
			Country: countries[i%len(countries)],
			Hour:    hour,
		}
		if i == numRows-1 && numRows > 1 {
			fk = otherFlow(int(hour))
		}
		m[fk] = Entry{
			Up:    int64(100 + i*3),
			Down:  int64(1000 + i*17),
			Conns: int64(1 + i%5),
		}
	}
	return m
}

func TestDecodeFlowsDifferential(t *testing.T) {
	encodedRoundTrip := encodeFlows(map[flowKey]Entry{
		{App: "curl", Site: "example.com", Node: "HK-01", Rule: "MATCH", Policy: "Proxy", Country: "HK", Hour: 0}:              {Up: 10, Down: 20, Conns: 1},
		{App: Unknown, Site: "日本語.jp", Node: "节点\"A\"\\B", Rule: "DOMAIN,a\tb\nc", Policy: "DIRECT", Country: "LAN", Hour: 23}: {Up: 300, Down: 400, Conns: 2},
		otherFlow(12): {Up: 50, Down: 60, Conns: 0},
		{App: "emoji-🚀", Site: "a/b", Node: "n\b\f\r\n\t", Rule: "r", Policy: "p", Country: "US", Hour: 15}: {Up: 999999999999, Down: 888888888888, Conns: 42},
	})

	validCases := []struct {
		name string
		data []byte
	}{
		{name: "encoded_roundtrip", data: encodedRoundTrip},
		{name: "empty_rows", data: []byte(`{"rows":[]}`)},
		{name: "null_rows", data: []byte(`{"rows":null}`)},
		{name: "empty_object", data: []byte(`{}`)},
		{name: "top_level_null", data: []byte(`null`)},
		{name: "whitespace_formatted", data: []byte(" \n\t { \n \"rows\" : [ \n [ \"a\" , \"b\" , \"c\" , \"d\" , \"e\" , \"f\" , 5 , 10 , 20 , 3 ] \n ] } \r\n ")},
		{name: "unknown_top_level_fields", data: []byte(`{"version":2,"meta":{"nested":[1,true,false,null,"x\"y\\z"]},"rows":[["a","b","c","d","e","f",1,2,3,4]],"extra":123.45e-2}`)},
		{name: "case_insensitive_rows_key", data: []byte(`{"Rows":[["a","b","c","d","e","f",1,2,3,4]]}`)},
		{name: "escaped_rows_key", data: []byte(`{"\u0072ows":[["a","b","c","d","e","f",1,2,3,4]]}`)},
		{name: "duplicate_rows_key", data: []byte(`{"rows":[["old","b","c","d","e","f",1,2,3,4]],"rows":[["new","b","c","d","e","f",2,3,4,5]]}`)},
		{name: "nine_elements_no_conns", data: []byte(`{"rows":[["a","b","c","d","e","f",7,100,200]]}`)},
		{name: "extra_trailing_elements", data: []byte(`{"rows":[["a","b","c","d","e","f",7,100,200,5,"ignored",{"k":[1,2]},true,null]]}`)},
		{name: "malformed_tenth_conns_ignored", data: []byte(`{"rows":[
			["a","b","c","d","e","f",7,100,200,"not-an-int"],
			["a2","b","c","d","e","f",7,100,200,1.5],
			["a3","b","c","d","e","f",7,100,200,true],
			["a4","b","c","d","e","f",7,100,200,{}],
			["a5","b","c","d","e","f",7,100,200,999999999999999999999999]
		]}`)},
		{name: "malformed_and_short_rows_skipped", data: []byte(`{"rows":[
			null,
			[],
			["only","eight","elements","a","b","c",1,2],
			[123,"b","c","d","e","f",1,2,3,4],
			["a",true,"c","d","e","f",1,2,3,4],
			["a","b",{},"d","e","f",1,2,3,4],
			["a","b","c",[],"e","f",1,2,3,4],
			["a","b","c","d","e","f","bad-hour",2,3,4],
			["a","b","c","d","e","f",1.5,2,3,4],
			["a","b","c","d","e","f",1e2,2,3,4],
			["a","b","c","d","e","f",1,"bad-up",3,4],
			["a","b","c","d","e","f",1,2,999999999999999999999999,4],
			["good","b","c","d","e","f",8,10,20,3]
		]}`)},
		{name: "null_fields_in_row", data: []byte(`{"rows":[[null,"b",null,"d","e","f",null,null,20,null]]}`)},
		{name: "negative_and_boundary_ints", data: []byte(`{"rows":[
			["a","b","c","d","e","f",-0,0,-0,0],
			["a2","b","c","d","e","f",-1,-9223372036854775808,9223372036854775807,-5],
			["a3","b","c","d","e","f",257,10,20,1]
		]}`)},
		{name: "escaped_unicode_and_other_key", data: []byte(`{"rows":[
			["\u0000other","\u0000other","\u0000other","\u0000other","\u0000other","\u0000other",4,11,22,3],
			["\uD83D\uDE00","surrogate-\uD800-lone","low-\uDC00-lone","\/\\\"\b\f\n\r\t","\u4e2d\u6587","\u2014",5,33,44,6]
		]}`)},
		{name: "duplicate_flow_keys_aggregated", data: []byte(`{"rows":[
			["app","site","node","rule","policy","US",10,100,200,1],
			["\u0061pp","site","node","rule","policy","US",10,50,75,2],
			["app","site","node","rule","policy","US",266,5,10,3]
		]}`)},
		{name: "invalid_utf8_in_string", data: []byte("{\"rows\":[[\"a\xffb\",\"site\",\"node\",\"rule\",\"policy\",\"US\",1,2,3,4]]}")},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			want, wantErr := decodeFlowsLegacy(tc.data)
			got, gotErr := decodeFlows(tc.data)
			if wantErr != nil {
				t.Fatalf("legacy unexpectedly failed on %q: %v", tc.name, wantErr)
			}
			if gotErr != nil {
				t.Fatalf("decodeFlows failed on %q: %v", tc.name, gotErr)
			}
			if got == nil {
				t.Fatalf("decodeFlows returned nil map on %q", tc.name)
			}
			if !maps.Equal(got, want) {
				t.Fatalf("mismatch on %q:\ngot:  %#v\nwant: %#v", tc.name, got, want)
			}
		})
	}

	errorCases := []struct {
		name string
		data []byte
	}{
		{name: "empty_input", data: []byte("")},
		{name: "whitespace_only", data: []byte("   \n\t ")},
		{name: "top_level_array", data: []byte(`[]`)},
		{name: "top_level_string", data: []byte(`"rows"`)},
		{name: "top_level_number", data: []byte(`42`)},
		{name: "trailing_garbage", data: []byte(`{"rows":[]} trailing`)},
		{name: "trailing_comma_object", data: []byte(`{"rows":[],}`)},
		{name: "trailing_comma_rows", data: []byte(`{"rows":[["a","b","c","d","e","f",1,2,3],]}`)},
		{name: "trailing_comma_row", data: []byte(`{"rows":[["a","b","c","d","e","f",1,2,3,]]}`)},
		{name: "rows_not_array", data: []byte(`{"rows":{}}`)},
		{name: "row_not_array", data: []byte(`{"rows":[123]}`)},
		{name: "row_is_object", data: []byte(`{"rows":[{}]}`)},
		{name: "truncated_object", data: []byte(`{"rows":[`)},
		{name: "truncated_string", data: []byte(`{"rows":[["unterminated`)},
		{name: "unescaped_control_char", data: []byte("{\"rows\":[[\"a\x01b\",\"b\",\"c\",\"d\",\"e\",\"f\",1,2,3]]}")},
		{name: "invalid_escape", data: []byte(`{"rows":[["\x20","b","c","d","e","f",1,2,3]]}`)},
		{name: "short_unicode_escape", data: []byte(`{"rows":[["\u123","b","c","d","e","f",1,2,3]]}`)},
		{name: "leading_zero_number", data: []byte(`{"rows":[["a","b","c","d","e","f",01,2,3]]}`)},
		{name: "invalid_number_dot", data: []byte(`{"rows":[["a","b","c","d","e","f",1.,2,3]]}`)},
		{name: "invalid_syntax_in_skipped_row", data: []byte(`{"rows":[[123,"b","c","d","e","f",1,2,invalid]]}`)},
		{name: "invalid_syntax_in_unknown_field", data: []byte(`{"bad":tru,"rows":[]}`)},
		{name: "missing_colon", data: []byte(`{"rows" []}`)},
	}

	for _, tc := range errorCases {
		t.Run("err_"+tc.name, func(t *testing.T) {
			_, wantErr := decodeFlowsLegacy(tc.data)
			_, gotErr := decodeFlows(tc.data)
			if wantErr == nil {
				t.Fatalf("legacy unexpectedly succeeded on error case %q", tc.name)
			}
			if gotErr == nil {
				t.Fatalf("decodeFlows succeeded on error case %q, want error (legacy err: %v)", tc.name, wantErr)
			}
		})
	}
}

func TestDecodeFlowsAllocsRegression(t *testing.T) {
	data := encodeFlows(generateTestFlows(maxFlows))
	got, err := decodeFlows(data)
	if err != nil {
		t.Fatalf("decodeFlows failed: %v", err)
	}
	if len(got) != maxFlows {
		t.Fatalf("decoded %d flows, want %d", len(got), maxFlows)
	}

	allocs := testing.AllocsPerRun(5, func() {
		m, err := decodeFlows(data)
		if err != nil || len(m) != maxFlows {
			t.Fatalf("unexpected decode result: len=%d err=%v", len(m), err)
		}
	})
	// Legacy decoder performs ~152,561 allocs/op for 8000 rows (~19 allocs/row).
	// Single-pass decoding with string interning should stay far below 2 allocs/row.
	const maxAllowedAllocs = 2000
	if allocs > maxAllowedAllocs {
		t.Fatalf("decodeFlows allocated %.0f times for %d rows (limit %d); per-field json.Unmarshal or slice overhead regressed", allocs, maxFlows, maxAllowedAllocs)
	}
}

func BenchmarkDecodeFlows_1000(b *testing.B) {
	data := encodeFlows(generateTestFlows(1000))
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		m, err := decodeFlows(data)
		if err != nil || len(m) != 1000 {
			b.Fatalf("decodeFlows: len=%d err=%v", len(m), err)
		}
	}
}

func BenchmarkDecodeFlows_8000(b *testing.B) {
	data := encodeFlows(generateTestFlows(maxFlows))
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		m, err := decodeFlows(data)
		if err != nil || len(m) != maxFlows {
			b.Fatalf("decodeFlows: len=%d err=%v", len(m), err)
		}
	}
}

func BenchmarkQueryWithFiltered_30d_2000Rows(b *testing.B) {
	dir := b.TempDir()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	s := Open(filepath.Join(dir, "usage.json"))
	s.now = func() time.Time { return now }

	const numDays = 60 // 30d window + 30d previous comparison period
	const rowsPerDay = 2000
	flows := generateTestFlows(rowsPerDay)
	encoded := encodeFlows(flows)

	for d := numDays - 1; d >= 0; d-- {
		k := now.AddDate(0, 0, -d).Format(dateFormat)
		day := newDay()
		for fk, e := range flows {
			day.addEntry(e)
			day.Hours[fk.Hour].addEntry(e)
			bump(day.Apps, fk.App, e)
			bump(day.Sites, fk.Site, e)
			bump(day.Nodes, fk.Node, e)
		}
		s.days[k] = day
		if err := writeAtomic(s.flowPath(k), encoded); err != nil {
			b.Fatal(err)
		}
	}
	s.dirty = true
	if err := s.Flush(); err != nil {
		b.Fatal(err)
	}

	s2 := Open(filepath.Join(dir, "usage.json"))
	s2.now = func() time.Time { return now }
	s2.Observe(coreapi.Connections{})
	s2.Observe(coreapi.Connections{UploadTotal: 10, DownloadTotal: 20})

	q := StatsQuery{
		Range: "30d",
		Where: map[string]string{DimApp: "app-01"},
	}
	b.ReportAllocs()
	for b.Loop() {
		r := s2.QueryWith(q, true)
		if r.Up == 0 || r.Prev == nil || r.Prev.Up == 0 {
			b.Fatalf("incomplete report: %+v", r)
		}
	}
}

// Fuzz all input forms against the historical decoder, not just encodeFlows output.
func FuzzDecodeFlowsCompatibility(f *testing.F) {
	for _, s := range []string{
		`{"rows":[["a","b","c","d","e","f",1,2,3,4]]}`,
		`{"rowſ":[["a","b","c","d","e","f",1,2,3]]}`,
		`{"rows":[["a","b","c","d","e","f",1,2,3]],"rows":[]}`,
		`{"rows":[["a\\b","\u0000","\ud800","d","e","f",1,-9223372036854775808,3]]}`,
		`{"rows":[[null,"b","c","d","e","f",1,2,3]]}`,
		`{"rows":[["a","b","c","d","e","f",01,2,3]]}`,
		`{"rows":[["a","b","c","d","e","f",1,2,3,]]}`,
		`{"rows":[["a","b","c","d","e","f",1,2,3]]}x`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, e1 := decodeFlows(data)
		want, e2 := decodeFlowsLegacy(data)
		if (e1 == nil) != (e2 == nil) || !maps.Equal(got, want) {
			t.Fatalf("different decode: got %v, %v; want %v, %v", got, e1, want, e2)
		}
	})
}

func TestDecodeFlowsLegacyDepth(t *testing.T) {
	for _, tc := range []struct {
		prefix, suffix string
		remaining      int
	}{
		{`{"meta":`, `}`, 9999},
		{`{"rows":[[`, `]]}`, 9997},
	} {
		for _, n := range []int{tc.remaining, tc.remaining + 1} {
			b := []byte(tc.prefix + strings.Repeat("[", n) + "0" + strings.Repeat("]", n) + tc.suffix)
			_, got := decodeFlows(b)
			_, want := decodeFlowsLegacy(b)
			if (got == nil) != (want == nil) {
				t.Fatalf("nesting %d: got %v, want %v", n, got, want)
			}
		}
	}
}
