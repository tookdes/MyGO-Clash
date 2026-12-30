//go:build !windows

package app

import (
	"context"
	"time"
)

func openWiFi() (*wifiFeed, error) {
	return &wifiFeed{poll: 5 * time.Second, close: func() {}, read: func(parent context.Context) (string, error) {
		ctx, cancel := context.WithTimeout(parent, 4*time.Second)
		defer cancel()
		ssid, err := wifiSSIDContext(ctx)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return ssid, err
	}}, nil
}
