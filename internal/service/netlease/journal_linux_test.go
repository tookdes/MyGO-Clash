package netlease

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrivateJournalFiles(t *testing.T) {
	for _, kind := range []string{"fifo", "symlink", "hardlink", "public"} {
		t.Run(kind, func(t *testing.T) {
			l, k := fixture(t)
			r := testRule(201, 1)
			if err := l.install([]rule{r}); err != nil {
				t.Fatal(err)
			}
			original := filepath.Join(filepath.Dir(l.path), "backup")
			if err := os.Rename(l.path, original); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "fifo":
				err = unix.Mkfifo(l.path, 0600)
			case "symlink":
				err = os.Symlink(original, l.path)
			case "hardlink":
				err = os.Link(original, l.path)
			case "public":
				if err = os.Rename(original, l.path); err == nil {
					err = os.Chmod(l.path, 0644)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := l.sweep(); err == nil || len(k.removed) != 0 {
				t.Fatal("unsafe journal accepted", err)
			}
		})
	}
}
