// Package logx writes the app's logs: files that rotate by size, and the
// last lines of a stream kept in memory to explain failures.
package logx

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// RotatingFile is a log file that moves to name.1, name.2, ... when it
// grows past MaxSize, keeping MaxFiles of them.
type RotatingFile struct {
	Path     string
	MaxSize  int64
	MaxFiles int

	mu   sync.Mutex
	f    *os.File
	size int64
}

// Write implements io.Writer.
func (r *RotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		if err := retryLogOp(r.open); err != nil {
			return 0, err
		}
	}
	if r.MaxSize > 0 && r.size+int64(len(p)) > r.MaxSize {
		if err := r.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	if err != nil {
		_ = r.f.Close()
		r.f = nil
	}
	return n, err
}

func (r *RotatingFile) open() error {
	if err := os.MkdirAll(filepath.Dir(r.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(r.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	r.f, r.size = f, fi.Size()
	return nil
}

func (r *RotatingFile) rotate() error {
	f := r.f
	r.f, r.size = nil, 0 // Any failure leaves Write free to reopen.
	if err := f.Close(); err != nil {
		return err
	}
	backup := func(i int) string { return fmt.Sprintf("%s.%d", r.Path, i) }
	keep := max(r.MaxFiles, 1)
	if err := retryLogOp(func() error { return os.Remove(backup(keep)) }); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for i := keep - 1; i >= 1; i-- {
		if err := retryLogOp(func() error { return os.Rename(backup(i), backup(i+1)) }); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := retryLogOp(func() error { return os.Rename(r.Path, backup(1)) }); err != nil {
		return err
	}
	return retryLogOp(r.open)
}

// Close closes the file.
func (r *RotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}

// Tail keeps the last lines written to it.
type Tail struct {
	mu    sync.Mutex
	lines []string
	n     int
	part  []byte
}

// NewTail keeps n lines.
func NewTail(n int) *Tail { return &Tail{n: n} }

// Write implements io.Writer.
func (t *Tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.part = append(t.part, p...)
	for {
		i := bytes.IndexByte(t.part, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimSpace(string(t.part[:i]))
		t.part = t.part[i+1:]
		if line == "" {
			continue
		}
		t.lines = append(t.lines, line)
		if len(t.lines) > t.n {
			t.lines = t.lines[len(t.lines)-t.n:]
		}
	}
	if len(t.part) > 4096 {
		t.part = t.part[:0]
	}
	return len(p), nil
}

// ProcessOutput keeps draining os/exec pipes even if the log fails or writes short.
func (t *Tail) ProcessOutput(log io.Writer) io.Writer {
	return &processOutput{t, log}
}

type processOutput struct {
	tail *Tail
	log  io.Writer
}

func (w *processOutput) Write(p []byte) (int, error) {
	_, _ = w.tail.Write(p)
	if w.log != nil {
		_, _ = w.log.Write(p)
	}
	return len(p), nil
}

// Lines returns the lines kept.
func (t *Tail) Lines() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.lines...)
}

// CleanOld deletes the log files in dir older than days.
func CleanOld(dir string, days int) {
	if days <= 0 {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.Contains(e.Name(), ".log") {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
