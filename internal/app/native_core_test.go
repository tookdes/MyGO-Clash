// Native PR tests exercise the real app, manager, IPC and embedded Mihomo.
// Only the service control plane is simulated: no installation, elevation,
// OS proxy writes, real interfaces or privileged listeners are involved.
package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/corehost"
	"github.com/mygo-clash/mygo-clash/internal/service"
)

// Keep Mihomo's process globals and cache.db out of the parent test binary.
// The pipe carries exactly the production bootstrap, then acts as the lease.
func TestNativeCoreProcess(t *testing.T) {
	if os.Getenv("MYGO_NATIVE_CORE_CHILD") != "1" {
		return
	}
	if err := corehost.Run(os.Stdin); err != nil {
		t.Fatal(err)
	}
}

type testCoreProcess struct {
	cmd   *exec.Cmd
	lease io.WriteCloser
	done  chan struct{}
	log   bytes.Buffer // read only after Wait has drained both streams
	err   error
}

// StartCore, Status and StopCoreInstance are the service boundary used by
// coremgr.ServiceLauncher. Do not signal by a PID read back from an RPC.
type testCoreService struct {
	mu     sync.Mutex
	boot   coreapi.Bootstrap
	status service.Status
	child  *testCoreProcess
	starts int
}

func newTestCoreService(t *testing.T) *testCoreService {
	t.Helper()
	s := &testCoreService{
		boot: coreapi.Bootstrap{Mode: "service", Home: t.TempDir(), Socket: startupAddress(t),
			ExitWithStdin: true, OwnerUID: -1, OwnerGID: -1, LogLevel: "error"},
		status: service.Status{PID: os.Getpid(), StartedAt: time.Now(), Revision: service.Revision,
			UpdateKey: service.UpdateKey, Updates: service.UpdateKey != ""},
	}
	t.Cleanup(func() {
		// Also reap the exact child if a failed assertion interrupted a launch.
		p, _ := s.current()
		if p == nil {
			return
		}
		_ = p.lease.Close()
		select {
		case <-p.done:
		case <-time.After(6 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
			t.Error("core ignored lease EOF")
		}
		if t.Failed() {
			t.Logf("core exit: %v\n%s", p.err, p.log.String())
		}
	})
	return s
}

func (s *testCoreService) current() (*testCoreProcess, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.child, s.starts
}

func (s *testCoreService) StartCore(ctx context.Context, req service.StartRequest) (service.Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return service.Status{}, err
	}
	if s.status.CoreRunning {
		return service.Status{}, errors.New("attempted overlapping core launches")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNativeCoreProcess$", "-test.timeout=90s")
	cmd.Env = append(os.Environ(), "MYGO_NATIVE_CORE_CHILD=1")
	configureTestCore(cmd)
	in, err := cmd.StdinPipe()
	if err != nil {
		return service.Status{}, err
	}
	p := &testCoreProcess{cmd: cmd, lease: in, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = &p.log, &p.log
	if err := cmd.Start(); err != nil {
		_ = in.Close()
		return service.Status{}, err
	}
	s.child = p
	s.starts++
	s.status.CoreRunning, s.status.CorePID, s.status.CoreID, s.status.CoreError = true, cmd.Process.Pid, req.CoreID(), ""
	go func() {
		p.err = cmd.Wait()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.status.CoreRunning, s.status.CorePID, s.status.CoreID = false, 0, ""
		if p.err != nil {
			s.status.CoreError = p.err.Error()
		}
		close(p.done)
	}()
	if err := json.NewEncoder(in).Encode(s.boot); err != nil {
		_ = in.Close()
		return service.Status{}, err
	}
	return s.status, nil
}

func (s *testCoreService) Status(context.Context) (service.Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, nil
}

func (s *testCoreService) StopCoreInstance(ctx context.Context, pid int, id string) error {
	s.mu.Lock()
	p := s.child
	match := s.status.CoreRunning && s.status.CorePID == pid && s.status.CoreID == id
	s.mu.Unlock()
	if !match {
		return fmt.Errorf("refusing stale stop for %d", pid)
	}
	_ = p.lease.Close()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.done:
		return p.err
	}
}
