package webrtc

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadPolicyState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if state, err := readPolicyState(path); err != nil || state == nil || len(state) != 0 {
		t.Fatalf("new state: %v, %v", state, err)
	}
	for _, raw := range []string{"null", "{", `{"browser":"value"}`} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		state, err := readPolicyState(path)
		if (err == nil) != (raw == `{"browser":"value"}`) || (err == nil && state["browser"] != "value") {
			t.Fatalf("%s: %v, %v", raw, state, err)
		}
	}
}
