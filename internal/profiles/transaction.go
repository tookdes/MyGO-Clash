package profiles

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mygo-clash/mygo-clash/internal/secure"
	"golang.org/x/text/unicode/norm"
)

func validUID(uid string) bool {
	if uid == "" || !utf8.ValidString(uid) || strings.TrimSpace(uid) != uid || strings.ContainsAny(uid, `/\.:*?"<>|`) || strings.IndexFunc(uid, unicode.IsControl) >= 0 {
		return false
	}
	key := uidKey(uid)
	switch key {
	case "INDEX", "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
		return false
	}
	if strings.HasPrefix(key, "COM") || strings.HasPrefix(key, "LPT") {
		return utf8.RuneCountInString(key) != 4 || !strings.ContainsAny(key[3:], "0123456789\u00b9\u00b2\u00b3")
	}
	return true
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
	owners := make(map[string]string)
	for _, p := range m.index.Items {
		owners[uidKey(p.UID)] = p.UID
	}
	// A UID cannot be both written and removed in the same batch.
	for _, p := range items {
		owners[uidKey(p.UID)] = ""
	}
	for _, uid := range remove {
		owner, seen := owners[uidKey(uid)]
		if !validUID(uid) || globalItem(uid) || (seen && owner != uid) {
			return fmt.Errorf("invalid deletion of %q", uid)
		}
		owners[uidKey(uid)] = ""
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
	next.Unconfirmed = maps.Clone(next.Unconfirmed)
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
	if next.Current != "" && !slices.ContainsFunc(next.Items, func(p Profile) bool { return p.UID == next.Current && p.IsProfile() }) {
		return errors.New("invalid current profile UID")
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
	// Removing an item releases its hold. Edits of a held item, including
	// a rollback, must be confirmed for the new bytes, never the old hash.
	for uid := range next.Unconfirmed {
		if !slices.ContainsFunc(next.Items, func(p Profile) bool { return p.UID == uid && p.Type == TypeRemote }) {
			delete(next.Unconfirmed, uid)
		}
	}
	for _, w := range writes {
		if _, held := next.Unconfirmed[w.uid]; held && !w.prev {
			next.hold(w.uid, w.data)
		}
	}
	before := m.index
	m.index = next
	if err := m.saveIndex(); err != nil {
		m.index = before
		return err
	}
	// Invalidate only after publication. Comparing timestamps or content
	// alone misses same-second edits and a rollback followed by its undo.
	for uid, flight := range m.updating {
		i := m.find(uid)
		if i < 0 || !m.index.Items[i].SameSyncProperties(flight.profile) {
			flight.stale = true
		}
	}
	if u := m.pending; u != nil {
		i := m.find(u.profile.UID)
		if i < 0 || next.Current != u.profile.UID || !next.Items[i].SameSyncProperties(u.profile) {
			m.pending = nil
		}
	}
	for _, w := range writes {
		if i := m.find(w.uid); i >= 0 && !next.Items[i].IsProfile() {
			m.extensionRevision++
		}
		if u := m.pending; u != nil && (w.uid == u.profile.UID || globalItem(w.uid) || slices.ContainsFunc(ExtensionKinds, func(k string) bool { return u.profile.Option.Extension(k) == w.uid })) {
			m.pending = nil
		}
		if flight := m.updating[w.uid]; flight != nil {
			flight.stale = true
		}
	}
	return nil
}

func (m *Manager) removeFilesLocked(uid string) {
	if validUID(uid) {
		_ = os.Remove(m.contentPath(uid))
		_ = os.Remove(m.prevPath(uid))
	}
}
