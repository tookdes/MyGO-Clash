package usage

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestDailyImportInvalidatesSnapshot(t *testing.T) {
	s, other := newStore(t), newStore(t)
	old, _ := requireDaily(t, s, 60)
	gen := s.snapshotGen
	other.Observe(snap(0, 0))
	other.Observe(snap(3, 5))
	if n, err := s.Import(other.Export("", "", "")); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := os.Stat(s.snapshotPath()); !os.IsNotExist(err) {
		t.Error("old snapshot still exists")
	}
	if data, _ := requireDaily(t, s, 60); bytes.Equal(old, data) || !bytes.Equal(data, s.Compact(60)) {
		t.Error("stale import")
	}
	if err := s.publishDailySnapshot(gen, old); !errors.Is(err, errDailyInvalidated) {
		t.Fatal("old generation republished", err)
	}
}

func TestStatisticsInputLimits(t *testing.T) {
	date := noon.Format(dateFormat)
	for _, kind := range []string{"dimensions", "rows", "invalid day", "orphan", "malformed"} {
		t.Run(kind, func(t *testing.T) {
			s := newStore(t)
			d := newDay()
			d.Up = 42
			ex := exported{Format: exportFormat, Days: map[string]*Day{date: d}, Flows: map[string]json.RawMessage{}}
			switch kind {
			case "dimensions":
				for i := range maxKeys + 2 {
					d.Sites[fmt.Sprint(i)] = Entry{Up: 1}
				}
			case "rows":
				const row = `["a","b","c","d","e","f",0,1,2,3]`
				ex.Flows[date] = []byte(`{"rows":[` + strings.Repeat(row+",", maxFlows+24) + row + `]}`)
			case "invalid day":
				ex.Days["not-a-date"] = d
			case "orphan":
				ex.Flows["2010-01-01"] = []byte(`{"rows":[]}`)
			case "malformed":
				ex.Flows[date] = []byte(`{"rows":false}`)
			}
			data, err := json.Marshal(ex)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Import(data); err == nil || s.dirty || len(s.days) != 0 {
				t.Error("partial or unbounded import")
			}
			for _, parse := range []func([]byte) (Source, error){ParseCompact, ParseCompactLazy} {
				if _, err := parse(data); err == nil {
					t.Error("invalid compact input accepted")
				}
			}
		})
	}
}

func TestStatisticsExcludedConnectionHistory(t *testing.T) {
	s := newStore(t)
	s.SetOptions(Options{Keep: 90, Exclude: func(c *coreapi.Connection) bool { return c.Metadata.Host == "private.example" }})
	s.Observe(snap(0, 0, conn("seed", "private.example", "secret", 0, 0)))
	s.Observe(snap(1, 3, conn("later", "private.example", "secret", 1, 3)))
	s.Observe(snap(1, 3))
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, db := range []*Store{s, Open(s.path)} {
		if page := db.Closed(ClosedQuery{}); page.Total != 0 {
			t.Fatal("excluded history retained", page.Total)
		}
	}
}

func TestStatisticsCSVTextCells(t *testing.T) {
	s := newStore(t)
	s.days[noon.Format(dateFormat)] = newDay()
	s.flowsFor(noon.Format(dateFormat)).add(flowKey{Site: "\t=1+1", Node: " +1", App: "@name", Policy: "-5", Rule: "safe"}, Entry{Down: 2})
	r := csv.NewReader(bytes.NewReader(s.ExportCSV("", "", "=device", nil)))
	rows, err := r.ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	for _, i := range []int{0, 3, 4, 5, 7} {
		if !strings.HasPrefix(rows[1][i], "'") {
			t.Errorf("unsafe cell %q", rows[1][i])
		}
	}
	if rows[1][6] != "safe" || rows[1][10] != "2" {
		t.Fatal(rows)
	}
}

func TestStatisticsImportDayUnion(t *testing.T) {
	s, other := newStore(t), newStore(t)
	s.SetOptions(Options{Keep: 0})
	for i := range maxInputDays {
		s.day(noon.AddDate(0, 0, -i)).Up = 1
	}
	other.day(noon).Down = 12
	other.day(noon.AddDate(0, 0, 1)).Down = 18
	if _, err := s.Import(other.Export("", "", "")); err == nil || len(s.days) != maxInputDays || s.day(noon).Down != 0 {
		t.Fatal("multiple imports exceeded day budget or partially merged", len(s.days))
	}
	if n, err := s.Import(other.Export("", noon.Format(dateFormat), "")); err != nil || n != 1 || s.day(noon).Down != 12 {
		t.Fatal("existing day at limit", err)
	}
}

func TestStatisticsImportUnionLimits(t *testing.T) {
	s, other := newStore(t), newStore(t)
	s.day(noon).Apps["existing"] = Entry{Up: 1}
	other.day(noon).Down = 42
	for i := range maxKeys {
		other.day(noon).Apps[fmt.Sprint(i)] = Entry{Down: 1}
	}
	if _, err := s.Import(other.Export("", "", "")); err == nil || s.day(noon).Down != 0 || len(s.day(noon).Apps) != 1 {
		t.Fatal("unbounded or partially applied merge")
	}
	delete(other.day(noon).Apps, "0")
	if _, err := s.Import(other.Export("", "", "")); err != nil || len(s.day(noon).Apps) != maxKeys {
		t.Fatal("rejected exact boundary", err)
	}
}

func TestStatisticsDamagedFilesAreIndependent(t *testing.T) {
	s := newStore(t)
	if err := os.MkdirAll(s.closedPath(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(s.flowPath(noon.Format(dateFormat))), 0700); err != nil {
		t.Fatal(err)
	}
	path := s.flowPath(noon.Format(dateFormat))
	if err := os.WriteFile(path, []byte(`{"rows":`), 0600); err != nil {
		t.Fatal(err)
	}
	s.SetOptions(Options{Keep: 0})
	s.loadClosed()
	s.Observe(snap(0, 0))
	s.Observe(snap(1, 2))
	if err := s.Flush(); err == nil {
		t.Fatal("unreadable history ignored")
	}
	if files, _ := filepath.Glob(path + ".corrupt-*"); len(files) != 1 {
		t.Fatal("damaged flow data discarded")
	}
	for _, file := range []string{s.path, path} {
		if b, err := os.ReadFile(file); err != nil || !json.Valid(b) {
			t.Fatal("unrelated write blocked", file, err)
		}
	}
}

func TestStatisticsPreserveDamagedHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	raw := []byte(`{"days":`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	s := Open(path)
	s.Observe(snap(0, 0))
	s.Observe(snap(1, 2))
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(path + ".corrupt-*")
	if len(files) != 1 {
		t.Fatal("overwrote damaged file without preserving it", files)
	}
	if b, err := os.ReadFile(files[0]); err != nil || !bytes.Equal(b, raw) {
		t.Fatal("missing original bytes")
	}
	if Open(path).Query(StatsQuery{Range: "today"}).Down != 2 {
		t.Fatal("new history was not saved")
	}
}
