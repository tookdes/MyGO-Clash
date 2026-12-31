package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsProxyProtectionUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name, old string
		interval  int
	}{
		{"fresh", "", 5},
		{"old defaults", `{"systemProxy":{"enabled":true,"guard":false,"guardInterval":30}}`, 5},
		{"custom interval", `{"systemProxy":{"enabled":true,"guard":true,"guardInterval":11}}`, 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.json")
			if tc.old != "" {
				if err := os.WriteFile(path, []byte(tc.old), 0600); err != nil {
					t.Fatal(err)
				}
			}
			store, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			sp := store.Get().SystemProxy
			if !sp.Guard || sp.GuardInterval != tc.interval || sp.Enabled != (tc.old != "") {
				t.Fatalf("guard=%v interval=%d enabled=%v", sp.Guard, sp.GuardInterval, sp.Enabled)
			}
			if _, _, err := store.Patch([]byte(`{"systemProxy":{"guard":false,"guardInterval":30}}`)); err != nil {
				t.Fatal(err)
			}
			reloaded, err := Load(path)
			if err != nil || reloaded.Get().SystemProxy.Guard {
				t.Fatal("explicit opt-out did not survive restart", err)
			}
		})
	}
}
