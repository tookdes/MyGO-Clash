package easynet

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func externalCommand(ctx context.Context, path string, args ...string) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_SUSPENDED}
	return cmd, nil
}

// The job handle stays in this process only. A crash closes it and releases
// the child's adapter and RPC port. Don't let the child run before assignment.
func startExternal(cmd *exec.Cmd) (func(), error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	closeJob := func() { _ = windows.CloseHandle(job) }
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		closeJob()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		closeJob()
		return nil, err
	}
	if err := assignAndResume(job, uint32(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		closeJob()
		return nil, err
	}
	return closeJob, nil
}

func assignAndResume(job windows.Handle, pid uint32) error {
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		return err
	}
	// os/exec closes the primary thread handle. An already-running helper
	// in the snapshot is not proof that the suspended thread was resumed.
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ThreadEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Thread32First(snapshot, &entry); err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID != pid {
			continue
		}
		thread, oerr := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, entry.ThreadID)
		if errors.Is(oerr, windows.ERROR_INVALID_PARAMETER) {
			continue // the thread exited between snapshot and OpenThread
		}
		if oerr != nil {
			return oerr
		}
		count, resumeErr := windows.ResumeThread(thread)
		_ = windows.CloseHandle(thread)
		if resumed, resumeErr := resumedPrimary(count, resumeErr); resumeErr != nil || resumed {
			return resumeErr
		}
	}
	if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return errors.New("EasyTier: no suspended startup thread found")
	}
	return err
}

// CREATE_SUSPENDED accounts for one suspension only. Do not undo a
// debugger's or another owner's suspension. Fail startup so startExternal
// reaps the child instead of reporting a still-suspended process as ready.
func resumedPrimary(previous uint32, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	if previous > 1 {
		return false, fmt.Errorf("EasyTier startup thread still suspended (previous count %d)", previous)
	}
	return previous == 1, nil
}
