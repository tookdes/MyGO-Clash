package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Paths are where the service lives.
type Paths struct {
	Label      string // the service's name
	Bin        string
	Unit       string
	Home       string
	Socket     string
	CoreSocket string
	Logs       string
}

// Layout returns the paths of the service of the app named slug.
func Layout(slug string) Paths {
	p, _ := windowsLayout(slug)
	return p
}

// Pipe names remain usable by clients even if a folder lookup fails.
// Privileged operations must never fall back to environment or relative paths.
func windowsLayout(slug string) (Paths, error) {
	name := slug + "-service"
	p := Paths{
		Label:      name,
		Socket:     `\\.\pipe\` + name,
		CoreSocket: `\\.\pipe\` + name + "-core",
	}
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return p, err
	}
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return p, err
	}
	if !filepath.IsAbs(pf) || !filepath.IsAbs(pd) {
		return p, errors.New("invalid service folders")
	}
	p.Bin = filepath.Join(pf, name, name+".exe")
	p.Home = filepath.Join(pd, name, "core")
	p.Logs = filepath.Join(pd, name, "logs")
	return p, nil
}

func prepareDirs(p Paths) error {
	// ProgramData permits users to create subdirectories. Never trust a
	// pre-created service tree or attempt to mkdir the named pipe namespace.
	for _, dir := range []string{filepath.Dir(p.Home), p.Home, p.Logs} {
		if err := ensureDir(dir, 0o700); err != nil {
			return err
		}
		sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		owner, _, err := sd.Owner()
		if err != nil || owner == nil || (!owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
			return fmt.Errorf("untrusted service directory %q", dir)
		}
	}
	return nil
}

func install(cfg Config) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("installing the service needs an administrator")
	}
	if !validOwner(cfg.Owner) {
		return fmt.Errorf("invalid owner %q", cfg.Owner)
	}
	p, err := windowsLayout(cfg.Slug)
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	candidate, err := prepareExecutable(exe, p.Bin)
	if err != nil {
		return err
	}
	defer os.Remove(candidate)
	if err := removeService(m, p.Label); err != nil {
		return err
	}
	if err := retryWindowsBusy(func() error { return os.Rename(candidate, p.Bin) }); err != nil {
		return err
	}
	var s *mgr.Service
	err = retryWindowsBusy(func() error {
		var cerr error
		s, cerr = m.CreateService(p.Label, p.Bin, mgr.Config{
			DisplayName: "MyGO-Clash Service",
			Description: "Runs the MyGO-Clash core with the privileges TUN mode needs.",
			StartType:   mgr.StartAutomatic,
		}, "service", "run", "--name", cfg.Slug, "--owner", cfg.Owner)
		return cerr
	})
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
	}, 86400); err != nil {
		return fmt.Errorf("configure service recovery: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("configure service failure handling: %w", err)
	}
	return s.Start()
}

func retryWindowsBusy(fn func() error) error {
	var err error
	for range 20 {
		err = fn()
		if err == nil || (!errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) &&
			!errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
			!errors.Is(err, windows.ERROR_ACCESS_DENIED)) {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
	return err
}

func uninstall(slug string) error {
	p, err := windowsLayout(slug)
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if err := removeService(m, p.Label); err != nil {
		return err
	}
	if err := retryWindowsBusy(func() error { return os.RemoveAll(filepath.Dir(p.Bin)) }); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Dir(p.Home))
}

func removeService(m *mgr.Mgr, name string) error {
	var s *mgr.Service
	err := retryWindowsBusy(func() error {
		var err error
		s, err = m.OpenService(name)
		return err
	})
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open service %s: %w", name, err)
	}
	defer s.Close()
	return stopAndDelete(s, time.Sleep)
}

type installedService interface {
	Control(svc.Cmd) (svc.Status, error)
	Query() (svc.Status, error)
	Delete() error
}

func stopAndDelete(s installedService, sleep func(time.Duration)) error {
	status, stopErr := s.Control(svc.Stop)
	// A failed stop may just mean the service is already stopping or stopped.
	if stopErr != nil {
		var err error
		status, err = s.Query()
		if err != nil {
			return fmt.Errorf("query service after failed stop: %w", err)
		}
		if status.State != svc.Stopped && status.State != svc.StopPending {
			return fmt.Errorf("stop service: %w", stopErr)
		}
	}
	for i := 0; status.State != svc.Stopped; i++ {
		if i == 120 {
			return fmt.Errorf("timeout waiting for service to stop (state %d)", status.State)
		}
		sleep(100 * time.Millisecond)
		var err error
		status, err = s.Query()
		if err != nil {
			return fmt.Errorf("query service during stop: %w", err)
		}
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service: %w", err)
	}
	return nil
}

var (
	shell32         = windows.NewLazySystemDLL("shell32.dll")
	shellExecuteExW = shell32.NewProc("ShellExecuteExW")
)

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         windows.Handle
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     windows.Handle
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    windows.Handle
	dwHotKey     uint32
	hIcon        windows.Handle
	hProcess     windows.Handle
}

// Elevate runs the app's executable as an administrator with args, which
// shows the UAC prompt, and waits for it.
func Elevate(ctx context.Context, prompt string, args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	info := shellExecuteInfo{fMask: 0x00000040 /* SEE_MASK_NOCLOSEPROCESS */, lpVerb: verb, lpFile: file, lpParameters: params, nShow: 0}
	info.cbSize = uint32(unsafe.Sizeof(info))
	if r, _, err := shellExecuteExW.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return ErrCanceled
		}
		return err
	}
	defer windows.CloseHandle(info.hProcess)
	for {
		ev, err := windows.WaitForSingleObject(info.hProcess, 200)
		if err != nil {
			return err
		}
		if ev == windows.WAIT_OBJECT_0 {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.hProcess, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("the elevated command failed (exit code %d)", code)
	}
	return nil
}

// CurrentOwner identifies the user running the app to the service: their SID.
func CurrentOwner() string {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return ""
	}
	return u.User.Sid.String()
}
