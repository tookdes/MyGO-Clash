package usage

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// flowKey is one combination of the dimensions, in one hour.
type flowKey struct {
	App, Site, Node, Rule, Policy, Country string
	Hour                                   int8
}

func otherFlow(hour int) flowKey {
	return flowKey{otherKey, otherKey, otherKey, otherKey, otherKey, otherKey, int8(hour)}
}

func (k flowKey) get(dim string) string {
	switch dim {
	case DimApp:
		return k.App
	case DimSite:
		return k.Site
	case DimNode:
		return k.Node
	case DimRule:
		return k.Rule
	case DimPolicy:
		return k.Policy
	case DimCountry:
		return k.Country
	}
	return ""
}

// dayFlows are the combinations of a day.
type dayFlows struct {
	m       map[flowKey]Entry
	dirty   bool
	writing bool // retain the snapshot in memory until disk has caught up
}

func (f *dayFlows) add(k flowKey, e Entry) {
	cur, ok := f.m[k]
	if !ok && len(f.m) >= maxFlows {
		k = otherFlow(int(k.Hour))
		cur = f.m[k]
	}
	cur.addEntry(e)
	f.m[k] = cur
	f.dirty = true
}

// flowRow is a combination as files hold it:
// [app, site, node, rule, policy, country, hour, up, down, conns].
type flowRow []any

type flowFile struct {
	Rows []flowRow `json:"rows"`
}

func compareFlow(a, b flowKey) int {
	return cmp.Or(cmp.Compare(a.Hour, b.Hour), cmp.Compare(a.App, b.App),
		cmp.Compare(a.Site, b.Site), cmp.Compare(a.Node, b.Node), cmp.Compare(a.Rule, b.Rule),
		cmp.Compare(a.Policy, b.Policy), cmp.Compare(a.Country, b.Country))
}

func encodeFlows(m map[flowKey]Entry) []byte {
	rows := make([]flowRow, 0, len(m))
	for _, k := range slices.SortedFunc(maps.Keys(m), compareFlow) {
		e := m[k]
		rows = append(rows, flowRow{k.App, k.Site, k.Node, k.Rule, k.Policy, k.Country, k.Hour, e.Up, e.Down, e.Conns})
	}
	data, _ := json.Marshal(flowFile{rows})
	return data
}

var errInvalidFlowJSON = errors.New("invalid flow JSON")

const maxJSONDepth = 10000

func decodeFlows(data []byte) (map[flowKey]Entry, error) {
	d := flowDecoder{data: data}
	return d.decode()
}

type flowDecoder struct {
	data    []byte
	pos     int
	intern  map[string]string
	scratch []byte
}

func (d *flowDecoder) decode() (map[flowKey]Entry, error) {
	d.skipWS()
	if d.pos >= len(d.data) {
		return nil, errInvalidFlowJSON
	}
	if d.data[d.pos] == 'n' {
		if !d.consumeLiteral("null") {
			return nil, errInvalidFlowJSON
		}
		d.skipWS()
		if d.pos != len(d.data) {
			return nil, errInvalidFlowJSON
		}
		return map[flowKey]Entry{}, nil
	}
	if d.data[d.pos] != '{' {
		return nil, errInvalidFlowJSON
	}
	d.pos++
	d.skipWS()

	var m map[flowKey]Entry
	if d.pos < len(d.data) && d.data[d.pos] == '}' {
		d.pos++
		d.skipWS()
		if d.pos != len(d.data) {
			return nil, errInvalidFlowJSON
		}
		return map[flowKey]Entry{}, nil
	}

	for {
		if d.pos >= len(d.data) || d.data[d.pos] != '"' {
			return nil, errInvalidFlowJSON
		}
		key, err := d.readStringBytes()
		if err != nil {
			return nil, err
		}
		isRows := len(key) == 4 && ((key[0] == 'r' && key[1] == 'o' && key[2] == 'w' && key[3] == 's') ||
			strings.EqualFold(string(key), "rows"))

		d.skipWS()
		if d.pos >= len(d.data) || d.data[d.pos] != ':' {
			return nil, errInvalidFlowJSON
		}
		d.pos++
		d.skipWS()

		if isRows {
			rows, err := d.parseRows()
			if err != nil {
				return nil, err
			}
			m = rows
		} else {
			if err := d.skipValue(0); err != nil {
				return nil, err
			}
		}

		d.skipWS()
		if d.pos >= len(d.data) {
			return nil, errInvalidFlowJSON
		}
		switch d.data[d.pos] {
		case ',':
			d.pos++
			d.skipWS()
		case '}':
			d.pos++
			d.skipWS()
			if d.pos != len(d.data) {
				return nil, errInvalidFlowJSON
			}
			if m == nil {
				return map[flowKey]Entry{}, nil
			}
			return m, nil
		default:
			return nil, errInvalidFlowJSON
		}
	}
}

func (d *flowDecoder) parseRows() (map[flowKey]Entry, error) {
	if d.pos >= len(d.data) {
		return nil, errInvalidFlowJSON
	}
	if d.data[d.pos] == 'n' {
		if !d.consumeLiteral("null") {
			return nil, errInvalidFlowJSON
		}
		return map[flowKey]Entry{}, nil
	}
	if d.data[d.pos] != '[' {
		return nil, errInvalidFlowJSON
	}
	d.pos++
	d.skipWS()
	if d.pos < len(d.data) && d.data[d.pos] == ']' {
		d.pos++
		return map[flowKey]Entry{}, nil
	}

	capHint := min((len(d.data)-d.pos)/96, maxFlows)
	m := make(map[flowKey]Entry, capHint)
	if d.intern == nil {
		internCap := 64
		if capHint > 256 {
			internCap = 512
		}
		d.intern = make(map[string]string, internCap)
	}

	for {
		if d.pos >= len(d.data) {
			return nil, errInvalidFlowJSON
		}
		switch d.data[d.pos] {
		case '[':
			if err := d.parseRow(m); err != nil {
				return nil, err
			}
		case 'n':
			if !d.consumeLiteral("null") {
				return nil, errInvalidFlowJSON
			}
		default:
			return nil, errInvalidFlowJSON
		}

		d.skipWS()
		if d.pos >= len(d.data) {
			return nil, errInvalidFlowJSON
		}
		switch d.data[d.pos] {
		case ',':
			d.pos++
			d.skipWS()
		case ']':
			d.pos++
			return m, nil
		default:
			return nil, errInvalidFlowJSON
		}
	}
}

func (d *flowDecoder) parseRow(m map[flowKey]Entry) error {
	d.pos++ // skip '['
	d.skipWS()
	if d.pos < len(d.data) && d.data[d.pos] == ']' {
		d.pos++
		return nil
	}

	var k flowKey
	var e Entry
	var hour int
	ok := true
	idx := 0

	for {
		if idx < 6 {
			if !ok {
				if err := d.skipValue(0); err != nil {
					return err
				}
			} else {
				s, valid, err := d.readRowString()
				if err != nil {
					return err
				}
				if !valid {
					ok = false
				} else {
					switch idx {
					case 0:
						k.App = s
					case 1:
						k.Site = s
					case 2:
						k.Node = s
					case 3:
						k.Rule = s
					case 4:
						k.Policy = s
					case 5:
						k.Country = s
					}
				}
			}
		} else if idx < 9 {
			if !ok {
				if err := d.skipValue(0); err != nil {
					return err
				}
			} else {
				v, valid, err := d.readRowInt64()
				if err != nil {
					return err
				}
				if !valid {
					ok = false
				} else {
					switch idx {
					case 6:
						if v < math.MinInt || v > math.MaxInt {
							ok = false
						} else {
							hour = int(v)
						}
					case 7:
						e.Up = v
					case 8:
						e.Down = v
					}
				}
			}
		} else if idx == 9 {
			if !ok {
				if err := d.skipValue(0); err != nil {
					return err
				}
			} else {
				v, valid, err := d.readRowInt64()
				if err != nil {
					return err
				}
				if valid {
					e.Conns = v
				}
			}
		} else {
			if err := d.skipValue(0); err != nil {
				return err
			}
		}

		idx++
		d.skipWS()
		if d.pos >= len(d.data) {
			return errInvalidFlowJSON
		}
		switch d.data[d.pos] {
		case ',':
			d.pos++
			d.skipWS()
		case ']':
			d.pos++
			if ok && idx >= 9 {
				k.Hour = int8(hour)
				cur := m[k]
				cur.addEntry(e)
				m[k] = cur
			}
			return nil
		default:
			return errInvalidFlowJSON
		}
	}
}

func (d *flowDecoder) skipWS() {
	data := d.data
	i := d.pos
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			d.pos = i
			return
		}
	}
	d.pos = i
}

func (d *flowDecoder) consumeLiteral(lit string) bool {
	if len(d.data)-d.pos < len(lit) {
		return false
	}
	for i := 0; i < len(lit); i++ {
		if d.data[d.pos+i] != lit[i] {
			return false
		}
	}
	d.pos += len(lit)
	return true
}

func (d *flowDecoder) readRowString() (string, bool, error) {
	if d.pos >= len(d.data) {
		return "", false, errInvalidFlowJSON
	}
	switch d.data[d.pos] {
	case '"':
		b, err := d.readStringBytes()
		if err != nil {
			return "", false, err
		}
		if len(b) == 0 {
			return "", true, nil
		}
		if s, ok := d.intern[string(b)]; ok {
			return s, true, nil
		}
		s := string(b)
		d.intern[s] = s
		return s, true, nil
	case 'n':
		if !d.consumeLiteral("null") {
			return "", false, errInvalidFlowJSON
		}
		return "", true, nil
	default:
		if err := d.skipValue(0); err != nil {
			return "", false, err
		}
		return "", false, nil
	}
}

func (d *flowDecoder) readStringBytes() ([]byte, error) {
	d.pos++ // skip opening '"'
	start := d.pos
	data := d.data
	hasNonASCII := false
	for i := start; i < len(data); i++ {
		c := data[i]
		if c == '"' {
			d.pos = i + 1
			raw := data[start:i]
			if !hasNonASCII || utf8.Valid(raw) {
				return raw, nil
			}
			return d.sanitizeUTF8(raw), nil
		}
		if c == '\\' {
			return d.unescapeString(start, i)
		}
		if c < 0x20 {
			return nil, errInvalidFlowJSON
		}
		if c >= 0x80 {
			hasNonASCII = true
		}
	}
	return nil, errInvalidFlowJSON
}

func (d *flowDecoder) sanitizeUTF8(raw []byte) []byte {
	buf := d.scratch[:0]
	for len(raw) > 0 {
		if raw[0] < 0x80 {
			buf = append(buf, raw[0])
			raw = raw[1:]
			continue
		}
		r, size := utf8.DecodeRune(raw)
		if r == utf8.RuneError && size == 1 {
			buf = utf8.AppendRune(buf, utf8.RuneError)
		} else {
			buf = append(buf, raw[:size]...)
		}
		raw = raw[size:]
	}
	d.scratch = buf
	return buf
}

func (d *flowDecoder) unescapeString(start, escPos int) ([]byte, error) {
	data := d.data
	prefix := data[start:escPos]
	var buf []byte
	if utf8.Valid(prefix) {
		buf = append(d.scratch[:0], prefix...)
	} else {
		buf = d.sanitizeUTF8(prefix)
	}

	i := escPos
	for i < len(data) {
		c := data[i]
		if c == '"' {
			d.pos = i + 1
			d.scratch = buf
			return buf, nil
		}
		if c == '\\' {
			i++
			if i >= len(data) {
				return nil, errInvalidFlowJSON
			}
			switch data[i] {
			case '"', '\\', '/':
				buf = append(buf, data[i])
				i++
			case 'b':
				buf = append(buf, '\b')
				i++
			case 'f':
				buf = append(buf, '\f')
				i++
			case 'n':
				buf = append(buf, '\n')
				i++
			case 'r':
				buf = append(buf, '\r')
				i++
			case 't':
				buf = append(buf, '\t')
				i++
			case 'u':
				r, ok := parseHex4(data[i+1:])
				if !ok {
					return nil, errInvalidFlowJSON
				}
				i += 5
				if utf16.IsSurrogate(r) {
					if i+6 <= len(data) && data[i] == '\\' && data[i+1] == 'u' {
						if r2, ok2 := parseHex4(data[i+2:]); ok2 {
							dec := utf16.DecodeRune(r, r2)
							if dec != utf8.RuneError {
								buf = utf8.AppendRune(buf, dec)
								i += 6
								continue
							}
						}
					}
					r = utf8.RuneError
				}
				buf = utf8.AppendRune(buf, r)
			default:
				return nil, errInvalidFlowJSON
			}
			continue
		}
		if c < 0x20 {
			return nil, errInvalidFlowJSON
		}
		if c < 0x80 {
			buf = append(buf, c)
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			buf = utf8.AppendRune(buf, utf8.RuneError)
		} else {
			buf = append(buf, data[i:i+size]...)
		}
		i += size
	}
	return nil, errInvalidFlowJSON
}

func parseHex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var v rune
	for i := 0; i < 4; i++ {
		c := b[i]
		var d rune
		switch {
		case c >= '0' && c <= '9':
			d = rune(c - '0')
		case c >= 'a' && c <= 'f':
			d = rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = rune(c-'A') + 10
		default:
			return 0, false
		}
		v = v<<4 | d
	}
	return v, true
}

func (d *flowDecoder) readRowInt64() (int64, bool, error) {
	if d.pos >= len(d.data) {
		return 0, false, errInvalidFlowJSON
	}
	c := d.data[d.pos]
	if c == 'n' {
		if !d.consumeLiteral("null") {
			return 0, false, errInvalidFlowJSON
		}
		return 0, true, nil
	}
	if c != '-' && (c < '0' || c > '9') {
		if err := d.skipValue(0); err != nil {
			return 0, false, err
		}
		return 0, false, nil
	}

	neg := false
	if c == '-' {
		neg = true
		d.pos++
		if d.pos >= len(d.data) {
			return 0, false, errInvalidFlowJSON
		}
		c = d.data[d.pos]
	}

	var u uint64
	overflow := false
	if c == '0' {
		d.pos++
	} else if c >= '1' && c <= '9' {
		for d.pos < len(d.data) {
			ch := d.data[d.pos]
			if ch < '0' || ch > '9' {
				break
			}
			digit := uint64(ch - '0')
			if !overflow {
				if u > (math.MaxUint64-digit)/10 {
					overflow = true
				} else {
					u = u*10 + digit
				}
			}
			d.pos++
		}
	} else {
		return 0, false, errInvalidFlowJSON
	}

	if d.pos < len(d.data) && (d.data[d.pos] == '.' || d.data[d.pos] == 'e' || d.data[d.pos] == 'E') {
		if err := d.skipNumberTail(); err != nil {
			return 0, false, err
		}
		return 0, false, nil
	}
	if overflow {
		return 0, false, nil
	}
	if neg {
		if u > 1<<63 {
			return 0, false, nil
		}
		return int64(-u), true, nil
	}
	if u > math.MaxInt64 {
		return 0, false, nil
	}
	return int64(u), true, nil
}

func (d *flowDecoder) skipNumberTail() error {
	if d.pos < len(d.data) && d.data[d.pos] == '.' {
		d.pos++
		if d.pos >= len(d.data) || d.data[d.pos] < '0' || d.data[d.pos] > '9' {
			return errInvalidFlowJSON
		}
		for d.pos < len(d.data) && d.data[d.pos] >= '0' && d.data[d.pos] <= '9' {
			d.pos++
		}
	}
	if d.pos < len(d.data) && (d.data[d.pos] == 'e' || d.data[d.pos] == 'E') {
		d.pos++
		if d.pos < len(d.data) && (d.data[d.pos] == '+' || d.data[d.pos] == '-') {
			d.pos++
		}
		if d.pos >= len(d.data) || d.data[d.pos] < '0' || d.data[d.pos] > '9' {
			return errInvalidFlowJSON
		}
		for d.pos < len(d.data) && d.data[d.pos] >= '0' && d.data[d.pos] <= '9' {
			d.pos++
		}
	}
	return nil
}

func (d *flowDecoder) skipString() error {
	d.pos++ // skip opening '"'
	data := d.data
	for i := d.pos; i < len(data); i++ {
		c := data[i]
		if c == '"' {
			d.pos = i + 1
			return nil
		}
		if c == '\\' {
			i++
			if i >= len(data) {
				return errInvalidFlowJSON
			}
			switch data[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				if _, ok := parseHex4(data[i+1:]); !ok {
					return errInvalidFlowJSON
				}
				i += 4
			default:
				return errInvalidFlowJSON
			}
			continue
		}
		if c < 0x20 {
			return errInvalidFlowJSON
		}
	}
	return errInvalidFlowJSON
}

func (d *flowDecoder) skipNumber() error {
	if d.pos < len(d.data) && d.data[d.pos] == '-' {
		d.pos++
	}
	if d.pos >= len(d.data) {
		return errInvalidFlowJSON
	}
	c := d.data[d.pos]
	if c == '0' {
		d.pos++
	} else if c >= '1' && c <= '9' {
		for d.pos < len(d.data) && d.data[d.pos] >= '0' && d.data[d.pos] <= '9' {
			d.pos++
		}
	} else {
		return errInvalidFlowJSON
	}
	return d.skipNumberTail()
}

func (d *flowDecoder) skipValue(depth int) error {
	if depth > maxJSONDepth {
		return errInvalidFlowJSON
	}
	d.skipWS()
	if d.pos >= len(d.data) {
		return errInvalidFlowJSON
	}
	switch d.data[d.pos] {
	case '"':
		return d.skipString()
	case '{':
		d.pos++
		d.skipWS()
		if d.pos < len(d.data) && d.data[d.pos] == '}' {
			d.pos++
			return nil
		}
		for {
			if d.pos >= len(d.data) || d.data[d.pos] != '"' {
				return errInvalidFlowJSON
			}
			if err := d.skipString(); err != nil {
				return err
			}
			d.skipWS()
			if d.pos >= len(d.data) || d.data[d.pos] != ':' {
				return errInvalidFlowJSON
			}
			d.pos++
			if err := d.skipValue(depth + 1); err != nil {
				return err
			}
			d.skipWS()
			if d.pos >= len(d.data) {
				return errInvalidFlowJSON
			}
			switch d.data[d.pos] {
			case ',':
				d.pos++
				d.skipWS()
			case '}':
				d.pos++
				return nil
			default:
				return errInvalidFlowJSON
			}
		}
	case '[':
		d.pos++
		d.skipWS()
		if d.pos < len(d.data) && d.data[d.pos] == ']' {
			d.pos++
			return nil
		}
		for {
			if err := d.skipValue(depth + 1); err != nil {
				return err
			}
			d.skipWS()
			if d.pos >= len(d.data) {
				return errInvalidFlowJSON
			}
			switch d.data[d.pos] {
			case ',':
				d.pos++
				d.skipWS()
			case ']':
				d.pos++
				return nil
			default:
				return errInvalidFlowJSON
			}
		}
	case 't':
		if !d.consumeLiteral("true") {
			return errInvalidFlowJSON
		}
		return nil
	case 'f':
		if !d.consumeLiteral("false") {
			return errInvalidFlowJSON
		}
		return nil
	case 'n':
		if !d.consumeLiteral("null") {
			return errInvalidFlowJSON
		}
		return nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return d.skipNumber()
	default:
		return errInvalidFlowJSON
	}
}

func (s *Store) flowPath(date string) string {
	return filepath.Join(s.dir, "flows", date+".json")
}

// flowsFor returns the combinations of a day to count into, read from its
// file the first time.
func (s *Store) flowsFor(date string) *dayFlows {
	if f, ok := s.flows[date]; ok {
		return f
	}
	f := &dayFlows{m: map[flowKey]Entry{}}
	if data, err := os.ReadFile(s.flowPath(date)); err == nil {
		if m, err := decodeFlows(data); err == nil {
			f.m = m
		}
	}
	s.flows[date] = f
	// Only the days being counted stay in memory; queries read the others.
	today := s.now().Format(dateFormat)
	for k, o := range s.flows {
		if k != date && k != today && !o.dirty && !o.writing {
			delete(s.flows, k)
		}
	}
	return f
}

// readFlows reads and decodes the combinations of a day from disk without
// holding s.mu, returning nil when the day has none recorded or was removed.
func (s *Store) readFlows(date string) map[flowKey]Entry {
	data, err := os.ReadFile(s.flowPath(date))
	if err != nil {
		return nil
	}
	m, err := decodeFlows(data)
	if err != nil {
		return nil
	}
	return m
}

// dirtyFlows encodes the days whose combinations changed.
func (s *Store) dirtyFlows() map[string][]byte {
	var out map[string][]byte
	for date, f := range s.flows {
		if !f.dirty {
			continue
		}
		if out == nil {
			out = map[string][]byte{}
		}
		out[date] = encodeFlows(f.m)
		f.dirty, f.writing = false, true
	}
	return out
}

func (s *Store) writeFlows(date string, data []byte) error {
	err := writeAtomic(s.flowPath(date), data)
	s.mu.Lock()
	if f, ok := s.flows[date]; ok && f.writing {
		f.writing = false
		f.dirty = f.dirty || err != nil
	} else if err == nil {
		// Retention may have pruned this day while the write was in flight.
		_ = os.Remove(s.flowPath(date))
	}
	s.mu.Unlock()
	return err
}

// pruneFlowFiles deletes the files of days before cut.
func (s *Store) pruneFlowFiles(cut string) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "flows"))
	if err != nil {
		return
	}
	for _, e := range entries {
		date := strings.TrimSuffix(e.Name(), ".json")
		if len(date) == len(dateFormat) && date < cut {
			_ = os.Remove(filepath.Join(s.dir, "flows", e.Name()))
		}
	}
}
