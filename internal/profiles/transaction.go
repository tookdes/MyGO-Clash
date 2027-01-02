package profiles

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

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

// ValidSyncUID marks names this client can represent on disk. Global
// extension names are handled separately by the sync protocol.
func ValidSyncUID(uid string) bool {
	return len(uid) <= 251 && validUID(uid) && !globalItem(uid)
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
	next.Refreshed = maps.Clone(next.Refreshed)
	return next
}

type itemWrite struct {
	uid  string
	data []byte
	prev bool
}

// commitLocked publishes the new index only after all writes succeed.
func (m *Manager) commitLocked(next diskIndex, writes ...itemWrite) (err error) {
	if m.recoveryErr != nil {
		return m.recoveryErr
	}
	if err := validateUIDs(m.index.Items, next.Items); err != nil {
		return err
	}
	if next.Current != "" && !slices.ContainsFunc(next.Items, func(p Profile) bool { return p.UID == next.Current && p.IsProfile() }) {
		return errors.New("invalid current profile UID")
	}
	lock, err := m.beginPublication()
	if err != nil {
		return err
	}
	defer lock.Close()
	if len(writes) != 0 {
		journal, prepErr := m.prepareJournal(writes)
		if prepErr != nil {
			return prepErr
		}
		defer func() {
			if err == nil {
				m.discardJournal(journal)
			} else if e := m.restoreJournal(journal); e != nil {
				m.recoveryErr = fmt.Errorf("profile recovery required on reopen: %w", e)
				err = errors.Join(err, m.recoveryErr)
			}
		}()
		for _, w := range writes {
			path, label := m.itemFile(w.uid, w.prev)
			if err := m.sealer.WriteFile(path, w.data, label); err != nil {
				return err
			}
		}
	}
	// Removing an item releases its hold. Edits of a held item, including
	// a rollback, must be confirmed for the new bytes, never the old hash.
	for uid := range next.Unconfirmed {
		if !slices.ContainsFunc(next.Items, func(p Profile) bool { return p.UID == uid && p.Type == TypeRemote }) {
			delete(next.Unconfirmed, uid)
		}
	}
	for _, w := range writes {
		if hash, held := next.Unconfirmed[w.uid]; held && !w.prev && hash != sha256.Sum256(w.data) {
			next.hold(w.uid, w.data)
		}
	}
	for uid := range next.Refreshed {
		if _, held := next.Unconfirmed[uid]; !held {
			delete(next.Refreshed, uid)
		}
	}
	before := m.index
	m.index = next
	if err := m.writeIndex(next); err != nil {
		m.index = before
		return err
	}
	if activeInputsChanged(before, next, writes) {
		m.activeRevision++
	}
	// A concurrent publisher may recreate a removed UID. Retire its old
	// files only while this commit still owns the directory lock.
	live := make(map[string]*Version, len(next.Items))
	for _, p := range next.Items {
		live[p.UID] = p.Prev
	}
	for _, p := range before.Items {
		if prev, ok := live[p.UID]; !ok {
			m.removeFilesLocked(p.UID)
		} else if prev == nil && p.Prev != nil {
			_ = os.Remove(m.prevPath(p.UID))
		}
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
		// Name and description do not affect the bytes applied by the core.
		if i < 0 || next.Current != u.profile.UID || !sameRuntimeSource(next.Items[i], u.profile) {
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
	if m.pending == nil {
		m.resetPendingLocked()
	}
	return nil
}

// Keep rollback tokens and generation fences in agreement. Download-only
// preferences can invalidate a fetch in flight, not the bytes already read.
func sameRuntimeSource(a, b Profile) bool {
	return a.Type == b.Type && a.URL == b.URL && !slices.ContainsFunc(ExtensionKinds, func(k string) bool {
		return a.Option.Extension(k) != b.Option.Extension(k)
	})
}

// Include extension/global rewrites but not unrelated profile downloads,
// selection persistence, quota counters or subscription confirmations.
func activeInputsChanged(before, next diskIndex, writes []itemWrite) bool {
	if before.Current != next.Current {
		return true
	}
	current := func(d diskIndex) Profile {
		for _, p := range d.Items {
			if p.UID == d.Current {
				return p
			}
		}
		return Profile{}
	}
	a, b := current(before), current(next)
	if !sameRuntimeSource(a, b) {
		return true
	}
	for _, w := range writes {
		if !w.prev && (w.uid == b.UID || globalItem(w.uid) || slices.ContainsFunc(ExtensionKinds, func(k string) bool { return b.Option.Extension(k) == w.uid })) {
			return true
		}
	}
	return false
}

func (m *Manager) removeFilesLocked(uid string) {
	if validUID(uid) {
		_ = os.Remove(m.contentPath(uid))
		_ = os.Remove(m.prevPath(uid))
	}
}
