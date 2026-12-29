package app

import (
	"context"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/app/locales"
	"github.com/mygo-clash/mygo-clash/internal/tools"
)

// A run owns its samples until it finishes or is stopped on the UI thread.
// SpeedTest may still emit "done" after cancellation during a transfer.
type speedRun struct {
	cancel   context.CancelFunc
	previous *speedResult
}

func (s *connectivityPage) speedError() string {
	_ = s.speedVer.Get()
	if s.speed != nil {
		return s.speed.Error
	}
	return ""
}

func (s *connectivityPage) beginSpeed(cancel context.CancelFunc) *speedRun {
	run := &speedRun{cancel, s.speed}
	s.speedRun, s.speedBusy = run, true
	s.speed = &speedResult{SpeedSample: tools.SpeedSample{Phase: "latency"}, Via: s.exit}
	s.bumpSpeed()
	return run
}

func (s *connectivityPage) stopSpeed() {
	if run := s.speedRun; run != nil {
		s.speedRun, s.speedBusy, s.speed = nil, false, run.previous
		run.cancel()
		s.bumpSpeed()
	}
}

// Publish the final values and busy state together. A stream error does not
// invalidate measurements from the other streams, but must stay visible.
func (s *connectivityPage) finishSpeed(run *speedRun, sample tools.SpeedSample, via string, err error) *speedResult {
	if s.speedRun != run {
		return nil
	}
	if err == context.Canceled {
		s.stopSpeed()
		return nil
	}
	if err == context.DeadlineExceeded {
		sample.Error = locales.CommonTimeout()
	} else if err != nil {
		sample.Error = err.Error()
	} else if sample.Error == "" && sample.Download == 0 && sample.Upload == 0 {
		sample.Error = locales.SpeedFailed()
	}
	s.speedRun, s.speedBusy = nil, false
	s.speed = &speedResult{sample, time.Now(), via}
	s.bumpSpeed()
	if err != nil || sample.Phase != "done" || (sample.Download == 0 && sample.Upload == 0) {
		return nil
	}
	return s.speed
}
