package profiles

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// The index is replaced by rename, so lock a stable file, not its inode.
// OS locks are released on process exit; never unlink the lock file.
func lockDirectory(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, ".mygo-publish.lock"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	if err := lockPublication(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("profile store is busy: %w", err)
	}
	return f, nil
}

// Another manager can be open between transactions. Never publish a stale
// draft over a newer index (including a recovery marker after a crash).
func (m *Manager) beginPublication() (*os.File, error) {
	f, err := lockDirectory(m.dir)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(m.indexPath())
	if err == nil && sha256.Sum256(b) != m.indexDigest {
		err = errors.New("profile index was replaced by another writer; reopen the store")
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
