//go:build !darwin && !linux && !windows

package service

import "errors"

func trackPeer(int) (*launchOwner, error) { return nil, errors.New("unsupported") }

func peerCredentials(int) (int, int, error) { return -1, 0, errors.New("unsupported") }
