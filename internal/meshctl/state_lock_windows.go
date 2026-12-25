//go:build windows

package meshctl

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

const (
	lockfileFailImmediately = 0x1
	lockfileExclusiveLock   = 0x2

	errLockViolation = syscall.Errno(33)
	errIOPending     = syscall.Errno(997)
)

func lockFlags(exclusive bool) uintptr {
	if exclusive {
		return lockfileExclusiveLock
	}
	return 0
}

// lockFile locks the first byte of the file, waiting until it is free.
func lockFile(f *os.File, exclusive bool) error {
	var ol syscall.Overlapped
	r, _, err := procLockFileEx.Call(f.Fd(), lockFlags(exclusive), 0, 1, 0, uintptr(unsafe.Pointer(&ol))) //nolint:gosec // G103: LockFileEx requires *OVERLAPPED
	runtime.KeepAlive(f)
	if r == 0 {
		return err
	}
	return nil
}

func tryLockFile(f *os.File, exclusive bool) (bool, error) {
	var ol syscall.Overlapped
	r, _, err := procLockFileEx.Call(f.Fd(), lockFlags(exclusive)|lockfileFailImmediately, 0, 1, 0, uintptr(unsafe.Pointer(&ol))) //nolint:gosec // G103: LockFileEx requires *OVERLAPPED
	runtime.KeepAlive(f)
	if r != 0 {
		return true, nil
	}
	if errors.Is(err, errLockViolation) || errors.Is(err, errIOPending) {
		return false, nil
	}
	return false, err
}

func unlockFile(f *os.File) error {
	var ol syscall.Overlapped
	r, _, err := procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&ol))) //nolint:gosec // G103: UnlockFileEx requires *OVERLAPPED
	runtime.KeepAlive(f)
	if r == 0 {
		return err
	}
	return nil
}
