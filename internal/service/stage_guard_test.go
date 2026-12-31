package service

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRejectReplacedStagedUpdateBeforeStop(t *testing.T) {
	s := &server{paths: Paths{Bin: filepath.Join(t.TempDir(), "service.exe")}}
	stage := stagedPath(s.paths)
	if err := os.WriteFile(stage, []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	sum, err := stagedDigest(s.paths)
	if err != nil {
		t.Fatal(err)
	}
	for _, orphan := range []bool{true, false} {
		if !orphan {
			s.staged = &sum
			if err := os.WriteFile(stage, []byte("different"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		w := httptest.NewRecorder()
		s.handleUpdateApply(w, httptest.NewRequest("POST", PathUpdateApply, nil))
		if w.Code != 409 {
			t.Fatal("unexpected update acceptance", w.Code)
		}
	}
}
