package app

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// A lane is a kind of work, not an attempt. Replacement in one lane must
// not cancel a pending proxy restore, a Mixed repair or an Apply budget in
// another. The scheduler never holds its mutex across a probe or app lock.
type runtimeLane uint8

const (
	workApply runtimeLane = iota
	workDebounce
	workMixed
	workTun
	workProxy
	workWake
	workSelections
	workCheckMixed
	workCheckTun
	workService
	workRestart
	laneCount
)

type runtimeTimer interface{ Stop() bool }

type runtimeJob struct {
	r      *runtimeReconciler
	lane   runtimeLane
	serial uint64
	due    time.Time
	run    func(*runtimeJob)
}

// A fixed set of slots and one alarm, with no idle tick and no permanent
// dispatcher goroutine. Blocking work in one lane cannot starve another.
type runtimeReconciler struct {
	intent  atomic.Uint64 // committed or possibly committed full configuration
	mu      sync.Mutex
	life    context.Context
	jobs    [laneCount]*runtimeJob
	serial  [laneCount]uint64
	alarm   *time.Timer
	due     time.Time
	alarmID uint64
}

func (a *App) afterRuntime(lane runtimeLane, wait time.Duration, run func(*runtimeJob)) *runtimeJob {
	r := &a.reconcile
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.life == nil {
		r.life = a.ctx
		context.AfterFunc(r.life, r.shutdown)
	}
	return r.enqueue(lane, wait, run)
}

func (r *runtimeReconciler) enqueue(lane runtimeLane, wait time.Duration, run func(*runtimeJob)) *runtimeJob {
	r.serial[lane]++
	j := &runtimeJob{r: r, lane: lane, serial: r.serial[lane], due: time.Now().Add(wait), run: run}
	if r.life.Err() == nil {
		r.jobs[lane] = j
		r.arm()
	}
	return j
}

// Stop also fences a dispatched callback which hasn't reached the owner
// lock yet. As with time.Timer, false means it may already be running.
func (j *runtimeJob) Stop() bool {
	r := j.r
	r.mu.Lock()
	defer r.mu.Unlock()
	if j.serial != r.serial[j.lane] {
		return false
	}
	r.serial[j.lane]++
	if r.jobs[j.lane] != j {
		return false
	}
	r.jobs[j.lane] = nil
	r.arm()
	return true
}

func (j *runtimeJob) current() bool {
	r := j.r
	r.mu.Lock()
	defer r.mu.Unlock()
	return j.serial == r.serial[j.lane] && r.life.Err() == nil
}

// Repeating checks schedule from completion, not from their start time.
// A delayed generation must never displace its successor on the way out.
func (j *runtimeJob) again(wait time.Duration) {
	r := j.r
	r.mu.Lock()
	defer r.mu.Unlock()
	if j.serial == r.serial[j.lane] && r.life.Err() == nil {
		r.enqueue(j.lane, wait, j.run)
	}
}

func (r *runtimeReconciler) arm() {
	var first time.Time
	for _, j := range r.jobs {
		if j != nil && (first.IsZero() || j.due.Before(first)) {
			first = j.due
		}
	}
	if first.Equal(r.due) {
		return
	}
	if r.alarm != nil {
		r.alarm.Stop()
		r.alarm = nil
	}
	r.due = first
	r.alarmID++
	if !first.IsZero() {
		id := r.alarmID
		r.alarm = time.AfterFunc(time.Until(first), func() { r.dispatch(id) })
	}
}

func (r *runtimeReconciler) dispatch(id uint64) {
	r.mu.Lock()
	if r.alarmID != id || r.life.Err() != nil {
		r.mu.Unlock()
		return
	}
	r.alarm, r.due = nil, time.Time{}
	now := time.Now()
	var ready []*runtimeJob
	for k, j := range r.jobs {
		if j != nil && !j.due.After(now) {
			r.jobs[k] = nil
			ready = append(ready, j)
		}
	}
	r.arm()
	r.mu.Unlock()
	for _, j := range ready {
		go func() {
			if j.current() {
				j.run(j)
			}
		}()
	}
}

func (r *runtimeReconciler) shutdown() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.jobs[:])
	r.arm()
}
