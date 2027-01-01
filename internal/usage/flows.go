package usage

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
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
	m          map[flowKey]Entry
	dirty      bool
	loadErr    error
	incomplete bool // recovered rows are usable locally, not a complete sync source
	writing    bool // retain the snapshot in memory until disk has caught up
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
	Rows       []flowRow `json:"rows"`
	Incomplete bool      `json:"incomplete,omitempty"`
}

func compareFlow(a, b flowKey) int {
	return cmp.Or(cmp.Compare(a.Hour, b.Hour), cmp.Compare(a.App, b.App),
		cmp.Compare(a.Site, b.Site), cmp.Compare(a.Node, b.Node), cmp.Compare(a.Rule, b.Rule),
		cmp.Compare(a.Policy, b.Policy), cmp.Compare(a.Country, b.Country))
}

func encodeFlows(m map[flowKey]Entry) []byte {
	return encodeFlowFile(m, false)
}

func encodeFlowFile(m map[flowKey]Entry, incomplete bool) []byte {
	rows := make([]flowRow, 0, len(m))
	for _, k := range slices.SortedFunc(maps.Keys(m), compareFlow) {
		e := m[k]
		rows = append(rows, flowRow{k.App, k.Site, k.Node, k.Rule, k.Policy, k.Country, k.Hour, e.Up, e.Down, e.Conns})
	}
	data, _ := json.Marshal(flowFile{Rows: rows, Incomplete: incomplete})
	return data
}

var errIncompleteHistory = errors.New("incomplete statistics history")

// Keep the original best-effort semantics for local queries and legacy data.
// Snapshot builders must instead check the error even with usable rows.
func decodeFlows(data []byte) (map[flowKey]Entry, error) {
	m, err := decodeFlowFile(data)
	if m != nil {
		return m, nil
	}
	return nil, err
}

func decodeFlowFile(data []byte) (map[flowKey]Entry, error) {
	if m, ok := decodeCompactFlows(data); ok {
		return m, nil
	}
	return decodeFlowsCompat(data)
}

type compactFlowReader struct {
	data   []byte
	pos    int
	intern map[string]string // indexed by the raw JSON string body, for this file only
}

func (d *compactFlowReader) take(c byte) bool {
	if d.pos < len(d.data) && d.data[d.pos] == c {
		d.pos++
		return true
	}
	return false
}

func (d *compactFlowReader) readString() (string, bool) {
	if !d.take('"') {
		return "", false
	}
	start := d.pos
	escaped := false
	for d.pos < len(d.data) {
		c := d.data[d.pos]
		d.pos++
		switch {
		case c == '"':
			raw := d.data[start : d.pos-1]
			if s, ok := d.intern[string(raw)]; ok {
				return s, true
			}
			if !escaped && utf8.Valid(raw) {
				s := string(raw)
				d.intern[s] = s
				return s, true
			}
			var s string
			// Let encoding/json handle escapes, invalid UTF-8 and surrogate pairs.
			if err := json.Unmarshal(d.data[start-1:d.pos], &s); err != nil {
				return "", false
			}
			d.intern[string(raw)] = s
			return s, true
		case c == '\\':
			escaped = true
			if d.pos == len(d.data) {
				return "", false
			}
			d.pos++ // skip the escaped byte; encoding/json validates the full token
		case c < 0x20:
			return "", false
		}
	}
	return "", false
}

func (d *compactFlowReader) readInt(bits int) (int64, bool) {
	start := d.pos
	d.take('-')
	digits := d.pos
	for d.pos < len(d.data) && d.data[d.pos] >= '0' && d.data[d.pos] <= '9' {
		d.pos++
	}
	if digits == d.pos || (d.pos-digits > 1 && d.data[digits] == '0') {
		return 0, false
	}
	n, err := strconv.ParseInt(string(d.data[start:d.pos]), 10, bits)
	return n, err == nil
}

func decodeCompactFlows(data []byte) (map[flowKey]Entry, bool) {
	const prefix = `{"rows":[`
	if !bytes.HasPrefix(data, []byte(prefix)) {
		return nil, false
	}
	d := compactFlowReader{data: data, pos: len(prefix), intern: make(map[string]string)}
	// Do not reserve a large map from an unvalidated byte count: on a
	// non-canonical file this map may be discarded immediately.
	m := make(map[flowKey]Entry)
	if !d.take(']') {
		for {
			if !d.take('[') {
				return nil, false
			}
			var k flowKey
			for _, dst := range [...]*string{&k.App, &k.Site, &k.Node, &k.Rule, &k.Policy, &k.Country} {
				s, ok := d.readString()
				if !ok || !d.take(',') {
					return nil, false
				}
				*dst = s
			}
			h, hOK := d.readInt(strconv.IntSize)
			if !hOK || !d.take(',') {
				return nil, false
			}
			up, upOK := d.readInt(64)
			if !upOK || !d.take(',') {
				return nil, false
			}
			down, downOK := d.readInt(64)
			if !downOK {
				return nil, false
			}
			var conns int64
			if d.take(',') {
				var cOK bool
				conns, cOK = d.readInt(64)
				if !cOK {
					return nil, false
				}
			}
			if !d.take(']') || h < 0 || h >= 24 || up < 0 || down < 0 || conns < 0 {
				return nil, false
			}
			k.Hour = int8(h)
			e := m[k]
			e.addEntry(Entry{Up: up, Down: down, Conns: conns})
			m[k] = e
			if d.take(']') {
				break
			}
			if !d.take(',') {
				return nil, false
			}
		}
	}
	if !d.take('}') || d.pos != len(data) {
		return nil, false
	}
	return m, true
}

func decodeFlowsCompat(data []byte) (map[flowKey]Entry, error) {
	var raw struct {
		Rows       [][]json.RawMessage `json:"rows"`
		Incomplete bool                `json:"incomplete"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	bad := raw.Rows == nil
	m := make(map[flowKey]Entry, len(raw.Rows))
	for _, r := range raw.Rows {
		if len(r) < 9 {
			bad = true
			continue
		}
		for _, field := range r[:min(len(r), 10)] {
			if bytes.Equal(field, []byte("null")) {
				bad = true
			}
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
			bad = true
			continue
		}
		if len(r) > 9 && json.Unmarshal(r[9], &e.Conns) != nil {
			bad = true
		}
		if hour < 0 || hour >= 24 || e.Up < 0 || e.Down < 0 || e.Conns < 0 {
			bad = true
		}
		k.Hour = int8(hour)
		cur := m[k]
		cur.addEntry(e)
		m[k] = cur
	}
	if raw.Incomplete {
		return m, errIncompleteHistory
	}
	if bad {
		return m, errStatistics
	}
	return m, nil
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
	path := s.flowPath(date)
	if data, err := os.ReadFile(path); err == nil {
		m, err := decodeFlowFile(data)
		if m != nil {
			f.m = m
		}
		if err != nil {
			f.incomplete = true
			if !errors.Is(err, errIncompleteHistory) {
				f.loadErr = replaceDamaged(path, data, encodeFlowFile(f.m, true))
			}
		}
	} else if d := s.days[date]; !os.IsNotExist(err) || d != nil && d.hasFlows {
		f.loadErr = err
	}
	if f.incomplete || f.loadErr != nil {
		s.snapshotGen++ // do not let an in-flight rebuild miss this failure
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
	m, _ := s.loadFlows(date)
	return m
}

// Legacy and totals-only days need not have a detail file. Other read
// errors and even partially decoded files must reach the sync caller.
func (s *Store) loadFlows(date string) (map[flowKey]Entry, error) {
	data, err := os.ReadFile(s.flowPath(date))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeFlowFile(data)
}

// dirtyFlows encodes the days whose combinations changed.
func (s *Store) dirtyFlows() (map[string][]byte, error) {
	var out map[string][]byte
	var err error
	for date, f := range s.flows {
		if !f.dirty {
			continue
		}
		if f.loadErr != nil {
			err = f.loadErr
			continue
		}
		if out == nil {
			out = map[string][]byte{}
		}
		out[date] = encodeFlowFile(f.m, f.incomplete)
		f.dirty, f.writing = false, true
	}
	return out, err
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
