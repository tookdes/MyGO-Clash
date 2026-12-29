package profiles

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/mygo-clash/mygo-clash/internal/secure"
	"golang.org/x/text/unicode/norm"
)

func validUID(uid string) bool {
	return uid != "" && !strings.ContainsAny(uid, `/\.:`) && uidKey(uid) != "INDEX"
}

// UIDs and sealing labels are case-sensitive, but their filenames may not
// be. Compare both generations: after an import, cleanup still uses old UIDs.
func validateUIDs(old, next []Profile) error {
	type owner struct {
		uid        string
		generation int
	}
	seen := make(map[string]owner, len(next))
	for generation, items := range [][]Profile{old, next} {
		for _, p := range items {
			if !validUID(p.UID) {
				return fmt.Errorf("invalid item %q", p.UID)
			}
			key := uidKey(p.UID)
			if g, reserved := globalByKey[key]; reserved && (p.UID != g.uid || p.Type != g.kind) {
				return fmt.Errorf("invalid global extension %q", p.UID)
			}
			if prev, ok := seen[key]; ok && (prev.uid != p.UID || prev.generation == generation) {
				return fmt.Errorf("conflicting profile UIDs %q and %q", prev.uid, p.UID)
			}
			seen[key] = owner{p.UID, generation}
		}
	}
	return nil
}

// ValidateSync checks the whole incoming set before a single item is
// published. commitLocked still checks the live index at each write.
func (m *Manager) ValidateSync(items []Profile, remove []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := validateUIDs(m.index.Items, items); err != nil {
		return err
	}
	for _, uid := range remove {
		if !validUID(uid) || globalItem(uid) {
			return fmt.Errorf("invalid deletion of %q", uid)
		}
	}
	for _, p := range items {
		if i := m.find(p.UID); i >= 0 && m.index.Items[i].IsProfile() != p.IsProfile() {
			return fmt.Errorf("cannot change the kind of %q", p.UID)
		}
	}
	return nil
}

func uidKey(uid string) string {
	return strings.ToUpper(strings.ToLower(norm.NFD.String(uid)))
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
	if err := validateUIDs(m.index.Items, next.Items); err != nil {
		return err
	}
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
