package secure

import (
	"errors"
	"math/rand/v2"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// A scanner can hold either file briefly. Retry only the metadata operation,
// never the preceding write, and never remove the original as a fallback.
func retryFileBusy(op func() error) error {
	for attempt := 0; ; attempt++ {
		err := op()
		if attempt == 6 || !(errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)) {
			return err
		}
		// Six waits, at most 189 ms including jitter.
		delay := 2 * time.Millisecond << attempt
		time.Sleep(delay + rand.N(delay/2))
	}
}

// RenameAtomic replaces path with a closed temporary file in the same directory.
func RenameAtomic(tmp, path string) error {
	return retryFileBusy(func() error { return os.Rename(tmp, path) })
}
