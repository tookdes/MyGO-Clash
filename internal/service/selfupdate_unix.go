//go:build !windows

package service

import "os"

func applyStaged(staged, bin string) error { return os.Rename(staged, bin) }
