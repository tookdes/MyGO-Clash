package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestStatsSyncOptIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	for _, tc := range []struct {
		json string
		want []string
	}{
		{"", []string{"profiles", "settings", "dns"}},
		{`{"sync":{"categories":["stats","dns"]}}`, []string{"stats", "dns"}},
		{`{"sync":{"categories":[]}}`, nil},
	} {
		if tc.json != "" {
			if err := os.WriteFile(path, []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Get().Sync.Categories; !slices.Equal(got, tc.want) {
			t.Fatalf("settings %q: got %v, want %v", tc.json, got, tc.want)
		}
	}
}
