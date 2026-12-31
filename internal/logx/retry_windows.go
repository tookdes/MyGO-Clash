package logx

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

func retryLogOp(op func() error) error {
	for attempt := 0; ; attempt++ {
		err := op()
		if attempt == 3 || (!errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
			!errors.Is(err, windows.ERROR_LOCK_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED)) {
			return err
		}
		time.Sleep(10 * time.Millisecond << attempt)
	}
}
