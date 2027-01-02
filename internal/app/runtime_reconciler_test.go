package app

import (
	"context"
	"sync/atomic"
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
		// Wait observes prior work, but advancing virtual time is not a
		// synchronization edge from this read to the next timer callback.
		var calls [laneCount]atomic.Int32
		counts := func() (v [laneCount]int32) {
			for i := range calls {
				v[i] = calls[i].Load()
			}
			return v
		}
		alarmState := func() (*time.Timer, uint64) {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.alarm, r.alarmID
		}
		idle := func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.alarm == nil && r.due.IsZero() && r.jobs == [laneCount]*runtimeJob{}
		}
		schedule := func(lane runtimeLane, wait time.Duration) *runtimeJob {
			return a.afterRuntime(lane, wait, func(j *runtimeJob) { calls[j.lane].Add(1) })
		}
		old := schedule(workProxy, 5*time.Second)
		alarm, alarmID := alarmState()
		for range 200 {
			schedule(workApply, time.Minute)
		}
		if current, id := alarmState(); current != alarm || id != alarmID {
			t.Fatal("later deadline churned the earliest alarm")
		}
		soon := schedule(workWake, time.Second)
		if current, _ := alarmState(); current == alarm || !soon.Stop() || soon.Stop() {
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
		if got := counts(); got != [laneCount]int32{} {
			t.Fatal("stale or early alarm", got)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		want := [laneCount]int32{workProxy: 1, workMixed: 1}
		if got := counts(); got != want {
			t.Fatal("lost independent work", got)
		}
		time.Sleep(57 * time.Second)
		synctest.Wait()
		want[workApply] = 1
		if got := counts(); got != want || !idle() {
			t.Fatal("idle alarm or duplicate work", got)
		}
		schedule(workCheckMixed, time.Hour)
		cancel()
		synctest.Wait()
		if !idle() || schedule(workCheckMixed, 0).current() {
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
		var writes atomic.Int32
		a.afterRuntime(workProxy, time.Second, func(*runtimeJob) { writes.Add(1) })
		next := a.afterRuntime(workApply, 4*time.Second, func(*runtimeJob) { writes.Add(10) })
		time.Sleep(time.Second)
		synctest.Wait()
		if writes.Load() != 1 || old.Stop() {
			t.Fatal("busy apply delayed proxy recovery")
		}
		close(release)
		synctest.Wait()
		if !next.current() {
			t.Fatal("late callback replaced a newer generation")
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if got := writes.Load(); got != 11 {
			t.Fatal("incorrect side effects", got)
		}
	})
}
