package profiles

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

func validUID(uid string) bool {
	return uid != "" && !strings.ContainsAny(uid, `/\.:`) && !strings.EqualFold(uid, "index")
}

// Callers hold mu and replace (rather than mutate) nested profile fields.
func (m *Manager) draft() diskIndex {
	next := m.index
	next.Items = slices.Clone(next.Items)
	next.Retries = maps.Clone(next.Retries)
	return next
}

type itemWrite struct {
	uid  string
	data []byte
	prev bool
}

// commitLocked publishes the new index only after all writes succeed. Keep
// the original file bytes (including legacy formats) for in-process rollback.
func (m *Manager) commitLocked(next diskIndex, writes ...itemWrite) (err error) {
	var undo []func() error
	defer func() {
		if err != nil {
			for _, restore := range slices.Backward(undo) {
				if e := restore(); e != nil {
					err = errors.Join(err, fmt.Errorf("restore profile file: %w", e))
				}
			}
		}
	}()
	for _, w := range writes {
		if !validUID(w.uid) {
			return fmt.Errorf("invalid item %q", w.uid)
		}
		path, label := m.contentPath(w.uid), contentLabel(w.uid)
		if w.prev {
			path, label = m.prevPath(w.uid), prevLabel(w.uid)
		}
		old, readErr := os.ReadFile(path)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return readErr
		}
		if err := m.sealer.WriteFile(path, w.data, label); err != nil {
			return err
		}
		undo = append(undo, func() error {
			if readErr != nil {
				return os.Remove(path)
			}
			return secure.WriteFileAtomic(path, old, 0o600)
		})
	}
	before := m.index
	m.index = next
	if err := m.saveIndex(); err != nil {
		m.index = before
		return err
	}
	return nil
}

func (m *Manager) removeFilesLocked(uid string) {
	if validUID(uid) {
		_ = os.Remove(m.contentPath(uid))
		_ = os.Remove(m.prevPath(uid))
	}
}
