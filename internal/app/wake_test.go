package app

import (
	"context"
	"testing"
	"testing/synctest"
)

func TestWakeTimerIdentityAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := &App{ctx: ctx}
		a.scheduleWake()
		old := a.wakeID
		a.scheduleWake()
		if a.nudgeWakeGuard(old) || !a.nudgeWakeGuard(a.wakeID) || a.claimWake(old) || a.wakeTimer == nil {
			t.Fatal("stale callback consumed the current timer")
		}
		a.wakeTimer.Stop()
		if !a.claimWake(a.wakeID) || a.claimWake(a.wakeID) {
			t.Fatal("current callback should run exactly once")
		}
		a.scheduleWake()
		a.wakeTimer.Stop()
		a.quitting = true
		if a.nudgeWakeGuard(a.wakeID) || a.claimWake(a.wakeID) {
			t.Fatal("callback accepted while quitting")
		}
		a.scheduleWake()
		if a.wakeTimer != nil {
			t.Fatal("timer scheduled while quitting")
		}
		a.quitting = false
		a.scheduleWake()
		a.wakeTimer.Stop()
		cancel()
		if a.claimWake(a.wakeID) {
			t.Fatal("callback accepted after cancellation")
		}
	})
}
