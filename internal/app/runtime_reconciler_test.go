package app

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestRuntimeReconcilerOneAlarmAndFencing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := &App{ctx: ctx}
		r := &a.reconcile
		var calls [laneCount]int
		schedule := func(lane runtimeLane, wait time.Duration) *runtimeJob {
			return a.afterRuntime(lane, wait, func(j *runtimeJob) { calls[j.lane]++ })
		}
		old := schedule(workProxy, 5*time.Second)
		alarm, alarmID := r.alarm, r.alarmID
		for range 200 {
			schedule(workApply, time.Minute)
		}
		if r.alarm != alarm || r.alarmID != alarmID {
			t.Fatal("later deadline churned the earliest alarm")
		}
		soon := schedule(workWake, time.Second)
		if r.alarm == alarm || !soon.Stop() || soon.Stop() {
			t.Fatal("deadline replacement or cancellation failed")
		}
		schedule(workProxy, 3*time.Second)
		schedule(workMixed, 3*time.Second)
		if old.current() || old.Stop() {
			t.Fatal("old callback consumed a replacement")
		}
		r.dispatch(alarmID)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if calls != [laneCount]int{} {
			t.Fatal("stale or early alarm", calls)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if calls[workProxy] != 1 || calls[workMixed] != 1 || calls[workApply] != 0 {
			t.Fatal("lost independent work", calls)
		}
		time.Sleep(57 * time.Second)
		synctest.Wait()
		if calls[workApply] != 1 || r.alarm != nil || !r.due.IsZero() {
			t.Fatal("idle alarm or duplicate work", calls)
		}
		schedule(workCheckMixed, time.Hour)
		cancel()
		synctest.Wait()
		if r.alarm != nil || r.jobs != [laneCount]*runtimeJob{} || schedule(workCheckMixed, 0).current() {
			t.Fatal("work survived shutdown")
		}
	})
}

func TestRuntimeReconcilerBlockedLaneCannotRearm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := &App{ctx: ctx}
		entered, release := make(chan struct{}), make(chan struct{})
		old := a.afterRuntime(workApply, time.Second, func(j *runtimeJob) {
			close(entered)
			<-release
			if j.current() {
				t.Error("retired callback passed the owner fence")
			}
			j.again(time.Nanosecond)
		})
		<-entered
		var writes int
		a.afterRuntime(workProxy, time.Second, func(*runtimeJob) { writes++ })
		next := a.afterRuntime(workApply, 4*time.Second, func(*runtimeJob) { writes += 10 })
		time.Sleep(time.Second)
		synctest.Wait()
		if writes != 1 || old.Stop() {
			t.Fatal("busy apply delayed proxy recovery")
		}
		close(release)
		synctest.Wait()
		if !next.current() {
			t.Fatal("late callback replaced a newer generation")
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if writes != 11 {
			t.Fatal("incorrect side effects", writes)
		}
	})
}
