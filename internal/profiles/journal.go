package profiles

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

// The sealed index is the commit point. While it contains a journal, all
// bodies belong to the old index, even if some replacements already ran.
// The side files contain the exact previous on-disk bytes (including legacy
// encodings), sealed per transaction. Large imports need only one extra
// body in memory at a time. Nothing here enters a sync bundle.
type fileJournal struct {
	ID    string        `json:"id"`
	Files []journalFile `json:"files"`
}

type journalFile struct {
	UID     string `json:"uid"`
	Prev    bool   `json:"prev,omitempty"`
	Missing bool   `json:"missing,omitempty"`
}

func (m *Manager) itemFile(uid string, prev bool) (path, label string) {
	if prev {
		return m.prevPath(uid), prevLabel(uid)
	}
	return m.contentPath(uid), contentLabel(uid)
}

func (m *Manager) undoPath(i int) string {
	return filepath.Join(m.dir, fmt.Sprintf(".mygo-undo-%d", i))
}

// A crash before the marker or after commit can leave side files behind.
// Only the store's exact decimal names and sealed, regular files qualify.
// Never clean up until index authentication and any recovery succeeded.
func (m *Manager) discardOrphanUndos() {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		n, ok := strings.CutPrefix(entry.Name(), ".mygo-undo-")
		i, err := strconv.Atoi(n)
		if !ok || err != nil || i < 0 || n != strconv.Itoa(i) || !entry.Type().IsRegular() {
			continue
		}
		p := m.undoPath(i)
		file, err := os.Open(p)
		if err != nil {
			continue
		}
		var header [64]byte
		count, _ := file.Read(header[:])
		_ = file.Close()
		if secure.HasCurrentEnvelope(header[:count]) {
			_ = os.Remove(p)
		}
	}
}

func (m *Manager) discardJournal(j *fileJournal) {
	for i, f := range j.Files {
		if !f.Missing {
			_ = os.Remove(m.undoPath(i))
		}
	}
}

// Called with mu held, before any writes. A failed preparation cannot have
// changed a published body. A stale side file alone never authorizes replay.
func (m *Manager) prepareJournal(writes []itemWrite) (*fileJournal, error) {
	j := &fileJournal{ID: rand.Text()}
	prepared := false
	defer func() {
		if !prepared {
			m.discardJournal(j)
		}
	}()
	for i, w := range writes {
		if !validUID(w.uid) {
			return nil, fmt.Errorf("invalid item %q", w.uid)
		}
		path, label := m.itemFile(w.uid, w.prev)
		old, err := os.ReadFile(path)
		missing := errors.Is(err, os.ErrNotExist)
		if err != nil && !missing {
			return nil, err
		}
		if !missing {
			if err := m.sealer.WriteFile(m.undoPath(i), old, "undo/"+j.ID+"/"+label); err != nil {
				return nil, err
			}
		}
		j.Files = append(j.Files, journalFile{UID: w.uid, Prev: w.prev, Missing: missing})
	}
	index := m.index
	index.Journal = j
	if err := m.writeIndex(index); err != nil {
		return nil, err
	}
	prepared = true
	return j, nil
}

// Idempotent across a second crash during recovery. Keep all side files
// until the old index without the marker is durable. Fail closed on missing
// evidence instead of publishing a mixture or overwriting a pending undo.
func (m *Manager) restoreJournal(j *fileJournal) error {
	for i, f := range j.Files {
		if !validUID(f.UID) {
			return errors.New("invalid profile journal")
		}
		path, label := m.itemFile(f.UID, f.Prev)
		if f.Missing {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		previous, err := m.sealer.ReadFile(m.undoPath(i), "undo/"+j.ID+"/"+label)
		if err != nil {
			return fmt.Errorf("read profile recovery data: %w", err)
		}
		if err := secure.WriteFileAtomic(path, previous, 0600); err != nil {
			return err
		}
	}
	index := m.index
	index.Journal = nil
	if err := m.writeIndex(index); err != nil {
		return err
	}
	m.index = index
	m.discardJournal(j)
	return nil
}
