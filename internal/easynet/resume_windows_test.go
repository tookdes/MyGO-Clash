package easynet

import (
	"errors"
	"testing"
)

func TestResumeThreadCounts(t *testing.T) {
	failure := errors.New("resume failed")
	for _, tc := range []struct {
		previous        uint32
		err             error
		resumed, failed bool
	}{
		{0, nil, false, false}, // a running helper, keep looking
		{1, nil, true, false},
		{2, nil, false, true},
		{127, nil, false, true},
		{^uint32(0), failure, false, true},
	} {
		got, err := resumedPrimary(tc.previous, tc.err)
		if got != tc.resumed || (err != nil) != tc.failed || (tc.err != nil && !errors.Is(err, tc.err)) {
			t.Errorf("count %d: resumed=%v err=%v", tc.previous, got, err)
		}
	}
}
