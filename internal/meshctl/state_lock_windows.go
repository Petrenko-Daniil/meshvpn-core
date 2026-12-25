//go:build windows

package meshctl

import (
	"context"
	"errors"
	"os"
	"runtime"
	"syscall"
	"time"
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

	errSharingViolation = syscall.Errno(32)
	errLockViolation    = syscall.Errno(33)
	errIOPending        = syscall.Errno(997)
)

func openStateLock(ctx context.Context, path string, initDir, create bool) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE)
	if initDir {
		// Rollback must be able to delete the lock while holding it. Keep
		// waiters at CreateFile so their handles cannot delay the deletion.
		share = syscall.FILE_SHARE_DELETE
	}
	disposition := uint32(syscall.OPEN_EXISTING)
	if create {
		disposition = syscall.OPEN_ALWAYS
	}
	for {
		h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, share,
			nil, disposition, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			return os.NewFile(uintptr(h), path), nil
		}
		if !errors.Is(err, errSharingViolation) {
			return nil, err
		}
		// If the initializer rolled back, do not recreate its lock between
		// CloseHandle and RemoveDirectory. An init can retry from Mkdir.
		disposition = syscall.OPEN_EXISTING
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(stateLockRetryDelay):
		}
	}
}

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
