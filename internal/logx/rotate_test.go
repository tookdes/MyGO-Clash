package logx

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRotationFailureReopens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.log")
	r := &RotatingFile{Path: path, MaxSize: 3}
	defer r.Close()
	if _, err := r.Write([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path+".1", "busy"), 0700); err != nil {
		t.Fatal(err)
	}
	var pe *os.PathError
	if n, err := r.Write([]byte("two")); n != 0 || !errors.As(err, &pe) || pe.Path != path+".1" || r.f != nil {
		t.Fatalf("rotation: n=%d err=%v file=%v", n, err, r.f)
	}
	if err := os.RemoveAll(path + ".1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Write([]byte("two")); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{path: "two", path + ".1": "one"} {
		if got, err := os.ReadFile(name); err != nil || string(got) != want {
			t.Fatalf("%s: %q, %v", name, got, err)
		}
	}
}

func TestProcessOutputRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	r := &RotatingFile{Path: filepath.Join(path, "core.log")}
	defer r.Close()
	tail := NewTail(2)
	out := tail.ProcessOutput(r)
	for _, p := range []string{"first\n", "last\n"} {
		if n, err := out.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("pipe: %d, %v", n, err)
		}
		if p == "first\n" {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := tail.Lines(); !slices.Equal(got, []string{"first", "last"}) {
		t.Fatal(got)
	}
	if got, err := os.ReadFile(r.Path); err != nil || string(got) != "last\n" {
		t.Fatalf("log: %q, %v", got, err)
	}
}
