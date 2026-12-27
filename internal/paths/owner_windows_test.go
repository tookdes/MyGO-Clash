package paths

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestChooseControlDir(t *testing.T) {
	roots := []string{"relative", `C:\` + strings.Repeat("x", 80), `C:\denied`, `O:\tmp`}
	ensure := func(dir string) error {
		switch filepath.Dir(dir) {
		case `C:\denied`:
			return errors.New("denied")
		case `O:\tmp`:
			return nil
		default:
			t.Fatalf("unexpected directory: %s", dir)
			return nil
		}
	}
	seen := map[string]bool{}
	for _, tc := range [][3]string{{"data", "app", "sid"}, {"other", "app", "sid"}, {"data", "dev", "sid"}, {"data", "app", "other"}} {
		dir, err := chooseControlDir(roots, tc[0], tc[1], tc[2], ensure)
		if err != nil || seen[dir] || filepath.Dir(dir) != `O:\tmp` || len(filepath.Join(dir, "control.sock")) > maxSocketPath {
			t.Fatalf("%v: %s, %v", tc, dir, err)
		}
		seen[dir] = true
	}
	if _, err := chooseControlDir(roots[:3], "data", "app", "sid", ensure); err == nil {
		t.Fatal("accepted unsafe fallback")
	}
}
