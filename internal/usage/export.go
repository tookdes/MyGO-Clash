package usage

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

const exportFormat = "mygo-clash-usage/v1"

// exported is the file Export writes and Import reads.
type exported struct {
	Format   string                     `json:"format"`
	Exported time.Time                  `json:"exported"`
	Device   string                     `json:"device,omitempty"`
	Days     map[string]*Day            `json:"days"`
	Flows    map[string]json.RawMessage `json:"flows,omitempty"`
}

func (s *Store) daysIn(from, to string) []string {
	var out []string
	for k := range s.days {
		if (from == "" || k >= from) && (to == "" || k <= to) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Export returns the days from from to to (both included, "" for no
// bound), with their combinations, as JSON that Import reads back.
func (s *Store) Export(from, to, device string) []byte {
	s.mu.Lock()
	exportedAt := s.now().UTC()
	keys := s.daysIn(from, to)
	days := make(map[string]*Day, len(keys))
	resident := make(map[string]map[flowKey]Entry)
	for _, k := range keys {
		days[k] = cloneDay(s.days[k])
		if f, ok := s.flows[k]; ok {
			resident[k] = maps.Clone(f.m)
		}
	}
	s.mu.Unlock()

	ex := exported{Format: exportFormat, Exported: exportedAt, Device: device, Days: days, Flows: map[string]json.RawMessage{}}
	for _, k := range keys {
		m, ok := resident[k]
		if !ok {
			m = s.readFlows(k)
		}
		if m != nil {
			ex.Flows[k] = encodeFlows(m)
		}
	}
	data, _ := json.MarshalIndent(ex, "", " ")
	return data
}

// ExportCSV returns the combinations of the days from from to to, one row
// per device, day, hour, app, site, node, rule, policy and country; a day
// without combinations gives its total alone. The store's own days are
// those of device local, when it is not ""; the others come from sources,
// by device name.
func (s *Store) ExportCSV(from, to, local string, others map[string]Source) []byte {
	var keys []string
	var days map[string]*Day
	var resident map[string]map[flowKey]Entry
	if local != "" {
		s.mu.Lock()
		keys = s.daysIn(from, to)
		days = make(map[string]*Day, len(keys))
		resident = make(map[string]map[flowKey]Entry)
		for _, k := range keys {
			if d := s.days[k]; d != nil {
				days[k] = &Day{Entry: d.Entry}
			}
			if f, ok := s.flows[k]; ok {
				resident[k] = maps.Clone(f.m)
			}
		}
		s.mu.Unlock()
	}

	var b bytes.Buffer
	b.WriteString("\xef\xbb\xbf") // spreadsheets read UTF-8 by it
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"device", "date", "hour", "app", "site", "node", "rule", "policy", "country", "upload", "download", "connections"})
	if local != "" {
		for _, k := range keys {
			m, ok := resident[k]
			if !ok {
				m = s.readFlows(k)
			}
			writeDayCSV(w, local, k, days[k], m)
		}
	}
	names := make([]string, 0, len(others))
	for n := range others {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		others[n].csvRows(w, n, from, to)
	}
	w.Flush()
	return b.Bytes()
}

func writeDayCSV(w *csv.Writer, device, date string, d *Day, m map[flowKey]Entry) {
	name := func(v string) string {
		if v == otherKey {
			return "(other)"
		}
		// CSV quoting does not stop spreadsheets evaluating formulas.
		trimmed := strings.TrimLeftFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == '\ufeff' })
		if strings.IndexAny(trimmed, "=+-@＝＋－＠") == 0 || strings.HasPrefix(v, "\t") || strings.HasPrefix(v, "\r") || strings.HasPrefix(v, "\n") {
			return "'" + v
		}
		return v
	}
	device, date = name(device), name(date)
	num := func(n int64) string { return strconv.FormatInt(n, 10) }
	if m == nil {
		if d != nil {
			_ = w.Write([]string{device, date, "", "", "", "", "", "", "", num(d.Up), num(d.Down), num(d.Conns)})
		}
		return
	}
	keys := make([]flowKey, 0, len(m))
	for fk := range m {
		keys = append(keys, fk)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Hour != keys[j].Hour {
			return keys[i].Hour < keys[j].Hour
		}
		return m[keys[i]].Up+m[keys[i]].Down > m[keys[j]].Up+m[keys[j]].Down
	})
	for _, fk := range keys {
		e := m[fk]
		_ = w.Write([]string{device, date, fmt.Sprintf("%02d", fk.Hour), name(fk.App), name(fk.Site), name(fk.Node), name(fk.Rule), name(fk.Policy), name(fk.Country),
			num(e.Up), num(e.Down), num(e.Conns)})
	}
}

// Import adds the days of a file Export wrote. A day both have takes the
// larger count of each figure, so that importing a file twice, or a file of
// this device's own, counts nothing twice. It returns how many days it
// read.
func (s *Store) Import(data []byte) (int, error) {
	if _, err := checkStatistics(data, MaxImportBytes); err != nil {
		return 0, err
	}
	var ex exported
	if err := json.Unmarshal(data, &ex); err != nil || ex.Format != exportFormat || !validDates(ex.Days, ex.Flows) {
		return 0, errors.New("the file is not a MyGO-Clash statistics export")
	}
	if len(ex.Days) == 0 {
		return 0, nil
	}
	incoming := make(map[string]map[flowKey]Entry, len(ex.Flows))
	for date, raw := range ex.Flows {
		m, err := decodeFlows(raw)
		if err != nil {
			return 0, err
		}
		incoming[date] = m
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return 0, s.loadErr
	}
	// Apply the day budget across imports too. Do not count dates that
	// retention will discard, or truncate an existing keep-all history.
	cut := s.cut(s.now())
	retained := 0
	for date := range s.days {
		if date >= cut {
			retained++
		}
	}
	// Check the union, not just the input: repeated small imports must
	// not bypass the store's normal cardinality limits. No partial merge.
	for date, d := range ex.Days {
		if date >= cut && s.days[date] == nil {
			retained++
			if retained > maxInputDays {
				return 0, errStatistics
			}
		}
		if cur := s.days[date]; cur != nil {
			for _, dim := range Dims {
				if !fitsUnion(cur.dim(dim), d.dim(dim), maxKeys, func(k string) bool { return k == otherKey }) {
					return 0, errStatistics
				}
			}
		}
	}
	resident := make(map[string]*dayFlows, len(incoming))
	for date, m := range incoming {
		f := s.flowsFor(date)
		if f.loadErr != nil {
			return 0, f.loadErr
		}
		if !fitsUnion(f.m, m, maxFlows, func(k flowKey) bool { return k == otherFlow(int(k.Hour)) }) {
			return 0, errStatistics
		}
		resident[date] = f
	}
	if err := os.Remove(s.snapshotPath()); err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	s.snapshotGen++
	for date, d := range ex.Days {
		if cur := s.days[date]; cur == nil {
			s.days[date] = d.fixed()
		} else {
			maxDay(cur, d)
		}
	}
	for date, m := range incoming {
		f := resident[date]
		for fk, e := range m {
			f.m[fk] = maxEntry(f.m[fk], e)
		}
		f.dirty = true
		s.flows[date] = f
		s.days[date].hasFlows = true
	}
	s.dirty = true
	s.pruneAt(s.now())
	return len(ex.Days), nil
}

func fitsUnion[K comparable](a, b map[K]Entry, limit int, other func(K) bool) bool {
	if len(a)+len(b) <= limit {
		return true
	}
	n := 0
	for k := range a {
		if !other(k) {
			n++
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok && !other(k) {
			n++
		}
	}
	return n <= limit
}

func maxEntry(a, b Entry) Entry {
	return Entry{Up: max(a.Up, b.Up), Down: max(a.Down, b.Down), Conns: max(a.Conns, b.Conns)}
}

func maxDay(dst, src *Day) {
	dst.Entry = maxEntry(dst.Entry, src.Entry)
	for h := range dst.Hours {
		dst.Hours[h] = maxEntry(dst.Hours[h], src.Hours[h])
	}
	for _, dim := range Dims {
		d := dst.dim(dim)
		for k, v := range src.dim(dim) {
			d[k] = maxEntry(d[k], v)
		}
	}
}

// compactFile is what Compact writes: the totals of every day, and the
// combinations of the latest compactFlowDays.
type compactFile struct {
	Days  map[string]*Day            `json:"days"`
	Flows map[string]json.RawMessage `json:"flows,omitempty"`
}

const (
	compactFlowDays = 31
	compactFlows    = 400
)

// Compact returns the days' totals, with the top names of each dimension
// and the rest as other, and the top combinations of the latest days, for
// another device to show and narrow.
func (s *Store) Compact(top int) []byte {
	s.mu.Lock()
	now := s.now()
	if s.snapshotErrorLocked(now) != nil {
		s.mu.Unlock()
		return nil
	}
	days, resident, since := s.snapshotCompactLocked(now)
	s.mu.Unlock()
	data, _ := s.buildCompact(top, since, days, resident)
	return data
}

func (s *Store) snapshotCompactLocked(now time.Time) (map[string]*Day, map[string]map[flowKey]Entry, string) {
	since := now.AddDate(0, 0, -(compactFlowDays - 1)).Format(dateFormat)
	days := make(map[string]*Day, len(s.days))
	resident := make(map[string]map[flowKey]Entry)
	for k, d := range s.days {
		days[k] = cloneDay(d)
		if k >= since {
			if f, ok := s.flows[k]; ok {
				resident[k] = maps.Clone(f.m)
			}
		}
	}
	return days, resident, since
}

func (s *Store) buildCompact(top int, since string, days map[string]*Day, resident map[string]map[flowKey]Entry) ([]byte, error) {
	out := compactFile{Days: map[string]*Day{}, Flows: map[string]json.RawMessage{}}
	for k, d := range days {
		if d == nil {
			continue
		}
		c := &Day{Entry: d.Entry, Hours: d.Hours}
		c.fixed()
		for _, dim := range Dims {
			trim(c.dim(dim), d.dim(dim), top)
		}
		out.Days[k] = c
		if k >= since {
			m, ok := resident[k]
			if !ok {
				var err error
				m, err = s.loadFlows(k)
				if err == nil && m == nil && d.hasFlows {
					err = os.ErrNotExist
				}
				if err != nil {
					return nil, fmt.Errorf("restore statistics detail for %s and retry: %w", k, err)
				}
			}
			if m != nil {
				out.Flows[k] = encodeFlows(topFlows(m, compactFlows))
			}
		}
	}
	return json.Marshal(out)
}

// SnapshotError checks resident data even when the app already has a frozen
// envelope. Cold files are checked when rebuilding, outside the store lock.
func (s *Store) SnapshotError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotErrorLocked(s.now())
}

func (s *Store) snapshotErrorLocked(now time.Time) error {
	if s.loadErr != nil || s.incomplete {
		return fmt.Errorf("restore usage.json and restart the app: %w", cmp.Or(s.loadErr, errIncompleteHistory))
	}
	since := now.AddDate(0, 0, -(compactFlowDays - 1)).Format(dateFormat)
	for date, f := range s.flows {
		if (f.loadErr != nil || f.incomplete) && date >= since && s.days[date] != nil {
			return fmt.Errorf("restore statistics detail for %s and restart the app: %w", date, cmp.Or(f.loadErr, errIncompleteHistory))
		}
	}
	return nil
}

// dailySnapshot is local only. Day limits work across restarts; Updated
// dates the last change to the compact data, not the last check.
type dailySnapshot struct {
	Day     string
	Top     int
	Updated time.Time
	Usage   json.RawMessage
}

func (s *Store) snapshotPath() string { return filepath.Join(s.dir, "daily.json") }

// DailyCompact freezes only the outgoing statistics for a local calendar day.
// Refuse even a cache hit if the source history could not be loaded: an
// incomplete local view is neither an intentional clear nor a new baseline.
func (s *Store) DailyCompact(top int) ([]byte, time.Time, error) {
	// Serialize cache fills without blocking live observations during historical reads.
	s.dailyMu.Lock()
	defer s.dailyMu.Unlock()
	for {
		s.mu.Lock()
		now, gen := s.now(), s.snapshotGen
		loadErr := s.snapshotErrorLocked(now)
		s.mu.Unlock()
		if loadErr != nil {
			return nil, time.Time{}, loadErr
		}
		day := now.Format(dateFormat)
		var prev dailySnapshot
		data, err := os.ReadFile(s.snapshotPath())
		valid := err == nil && json.Unmarshal(data, &prev) == nil && prev.Top == top &&
			!prev.Updated.IsZero() && len(prev.Usage) > 0 && prev.Usage[0] == '{'
		s.mu.Lock()
		if s.snapshotGen != gen {
			s.mu.Unlock()
			continue
		}
		if valid && prev.Day == day {
			s.mu.Unlock()
			return prev.Usage, prev.Updated, nil
		}
		days, resident, since := s.snapshotCompactLocked(now)
		s.mu.Unlock()
		payload, err := s.buildCompact(top, since, days, resident)
		if err != nil {
			return nil, time.Time{}, err
		}
		current := dailySnapshot{Day: day, Top: top, Updated: now.UTC().Truncate(time.Hour), Usage: payload}
		if valid && bytes.Equal(prev.Usage, current.Usage) {
			current.Updated = prev.Updated
		}
		if data, err := json.Marshal(current); err == nil && errors.Is(s.publishDailySnapshot(gen, data), errDailyInvalidated) {
			continue // Clear or retention removed this history while we were building it.
		}
		return current.Usage, current.Updated, nil
	}
}

var errDailyInvalidated = errors.New("daily snapshot invalidated")

func (s *Store) publishDailySnapshot(gen uint64, data []byte) error {
	return writeAtomicWithRename(s.snapshotPath(), data, func(tmp, path string) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.snapshotGen != gen {
			return errDailyInvalidated
		}
		// Generation check and final publication must be indivisible with Clear/prune.
		return secure.RenameAtomic(tmp, path)
	})
}

// topFlows keeps the n busiest combinations, and adds the rest to other,
// hour by hour.
func topFlows(m map[flowKey]Entry, n int) map[flowKey]Entry {
	if len(m) <= n {
		return m
	}
	keys := make([]flowKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := m[keys[i]], m[keys[j]]
		if a.Up+a.Down != b.Up+b.Down {
			return a.Up+a.Down > b.Up+b.Down
		}
		return compareFlow(keys[i], keys[j]) < 0
	})
	out := make(map[flowKey]Entry, n+24)
	for i, k := range keys {
		if i < n {
			out[k] = m[k]
			continue
		}
		o := otherFlow(int(k.Hour))
		e := out[o]
		e.addEntry(m[k])
		out[o] = e
	}
	return out
}

func trim(dst, src map[string]Entry, top int) {
	type kv struct {
		k string
		v Entry
	}
	list := make([]kv, 0, len(src))
	for k, v := range src {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool {
		if a, b := list[i].v.Up+list[i].v.Down, list[j].v.Up+list[j].v.Down; a != b {
			return a > b
		}
		return list[i].k < list[j].k
	})
	for i, e := range list {
		if i < top && e.k != otherKey {
			dst[e.k] = e.v
			continue
		}
		o := dst[otherKey]
		o.addEntry(e.v)
		dst[otherKey] = o
	}
}

// ParseCompact reads what Compact wrote and materializes its public Flows map.
func ParseCompact(data []byte) (Source, error) {
	return parseCompact(data, false)
}

// ParseCompactLazy retains flow rows for on-demand access by QueryWith and ExportCSV.
// Use ParseCompact instead when accessing Source.Flows directly.
func ParseCompactLazy(data []byte) (Source, error) {
	return parseCompact(data, true)
}

func parseCompact(data []byte, lazy bool) (Source, error) {
	cost, err := checkStatistics(data, MaxCompactBytes)
	if err != nil {
		return Source{}, err
	}
	var f compactFile
	if err := json.Unmarshal(data, &f); err != nil || !validDates(f.Days, f.Flows) {
		return Source{}, errStatistics
	}
	out := Source{Days: f.Days, cacheCost: cost}
	for _, d := range f.Days {
		d.fixed()
	}
	if !lazy {
		out.Flows = make(map[string]map[flowKey]Entry, len(f.Flows))
		for date, raw := range f.Flows {
			rows, err := decodeFlows(raw)
			if err != nil {
				return Source{}, err
			}
			out.Flows[date] = rows
		}
	} else if len(f.Flows) > 0 {
		out.lazy = &lazyFlows{raw: f.Flows}
	}
	return out, nil
}

// CSVRows are the rows ExportCSV writes for a source, without the header.
func (src Source) csvRows(w *csv.Writer, device, from, to string) {
	var dates []string
	for k := range src.Days {
		if (from == "" || k >= from) && (to == "" || k <= to) {
			dates = append(dates, k)
		}
	}
	sort.Strings(dates)
	for _, k := range dates {
		writeDayCSV(w, device, k, src.Days[k], src.flows(k))
	}
}
