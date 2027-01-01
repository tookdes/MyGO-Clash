package usage

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"time"
)

const (
	// MaxImportBytes applies to a full, indented export. Compact snapshots
	// travel inside a remote envelope with the smaller MaxCompactBytes limit.
	MaxImportBytes  = 128 << 20
	MaxCompactBytes = 32 << 20
	maxInputDays    = 3660
)

var errStatistics = errors.New("invalid or oversized statistics")

// Bound allocations BEFORE unmarshalling days (a Day contains 24 counters)
// or letting the compatibility decoder allocate [][]json.RawMessage. The v1
// format nests dimensions and the hours/rows arrays four levels deep. Scan
// without materializing flow keys, including when decoding remote data lazily.
func checkStatistics(data []byte, limit int) (int64, error) {
	if len(data) > limit {
		return 0, errStatistics
	}
	d := jsontext.NewDecoder(bytes.NewReader(data))
	var cost int64
	inFlows, rows := false, false
	for {
		depth := d.StackDepth()
		kind, n := d.StackIndex(depth)
		t, err := d.ReadToken()
		if err == io.EOF {
			return cost, nil
		}
		if err != nil || depth > 6 {
			return 0, errStatistics
		}
		k := t.Kind()
		if k == '}' || k == ']' {
			if inFlows && depth == 3 && !rows {
				return 0, errStatistics
			}
			if inFlows && depth == 5 && (n < 9 || n > 10) {
				return 0, errStatistics
			}
			continue
		}
		if kind == '{' && n%2 == 0 {
			switch depth {
			case 1:
				inFlows = bytes.EqualFold([]byte(t.String()), []byte("flows"))
			case 2:
				if n >= 2*maxInputDays {
					return 0, errStatistics
				}
				rows = false
				cost += 1024
			case 3:
				if inFlows {
					if rows || !bytes.EqualFold([]byte(t.String()), []byte("rows")) || d.PeekKind() != '[' {
						return 0, errStatistics
					}
					rows = true
				}
			case 4:
				if n >= 2*(maxKeys+1) {
					return 0, errStatistics
				}
				cost += 96
			}
			if depth != 2 && depth != 4 && n >= 128 {
				return 0, errStatistics
			}
		}
		if inFlows && depth == 2 && n%2 == 1 && k != '{' {
			return 0, errStatistics
		}
		if kind == '[' {
			switch {
			case inFlows && depth == 4:
				if n >= maxFlows+24 || k != '[' {
					return 0, errStatistics
				}
				cost += 320 // reserve space for a future decoded key, not just raw bytes
			case inFlows && depth == 5:
				if n >= 10 || n < 6 && k != '"' || n >= 6 && k != '0' {
					return 0, errStatistics
				}
				if n >= 6 {
					v, err := t.Int()
					if err != nil || v < 0 || n == 6 && v >= 24 {
						return 0, errStatistics
					}
				}
			default:
				if n >= 24 {
					return 0, errStatistics
				}
			}
		}
		// Bound the aggregate too: many individually legal days still
		// must not turn one file into an unbounded set of resident maps.
		if cost > int64(limit)*2 {
			return 0, errStatistics
		}
	}
}

func validDates(days map[string]*Day, flows map[string]json.RawMessage) bool {
	if days == nil || len(days) > maxInputDays {
		return false
	}
	for date, day := range days {
		if _, err := time.Parse(dateFormat, date); err != nil || day == nil {
			return false
		}
		for _, dim := range Dims {
			m := day.dim(dim)
			if _, other := m[otherKey]; len(m) > maxKeys && (!other || len(m) > maxKeys+1) {
				return false
			}
		}
	}
	for date := range flows {
		if days[date] == nil {
			return false
		}
	}
	return true
}
