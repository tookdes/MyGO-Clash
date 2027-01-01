//go:build !darwin && !linux && !windows

package service

import "errors"

func peerCredentials(int) (int, int, error) { return -1, 0, errors.New("unsupported") }
