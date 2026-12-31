package service

import (
	"errors"
	"fmt"
	"os"
)

func applyStaged(staged, bin string) error {
	rename := func(src, dst string) error {
		return retryWindowsBusy(func() error { return os.Rename(src, dst) })
	}
	// Rename replaces a stale backup without deleting the only good copy
	// if a previous rollback failed and bin is missing.
	old := bin + ".old"
	if err := rename(bin, old); err != nil {
		return err
	}
	if err := rename(staged, bin); err != nil {
		if rollback := rename(old, bin); rollback != nil {
			return errors.Join(err, fmt.Errorf("rollback failed (backup at %s): %w", old, rollback))
		}
		return err
	}
	return nil
}
