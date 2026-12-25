//go:build !windows

package meshctl

import (
	"context"
	"errors"
	"os"
	"runtime"
	"syscall"
)

func openStateLock(_ context.Context, path string, _ bool, create bool) (*os.File, error) {
	// Never create a symlink target or block on a FIFO before checking the type.
	flags := os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if create {
		flags |= os.O_CREATE
	}
	return os.OpenFile(path, flags, 0o600) //nolint:gosec // lock file inside the operator-chosen state dir, O_NOFOLLOW
}

func lockFlags(exclusive bool) int {
	if exclusive {
		return syscall.LOCK_EX
	}
	return syscall.LOCK_SH
}

func lockFile(f *os.File, exclusive bool) error {
	how := lockFlags(exclusive)
	for {
		err := syscall.Flock(int(f.Fd()), how) //nolint:gosec // G115: fd fits in int
		runtime.KeepAlive(f)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

func tryLockFile(f *os.File, exclusive bool) (bool, error) {
	err := syscall.Flock(int(f.Fd()), lockFlags(exclusive)|syscall.LOCK_NB) //nolint:gosec // G115: fd fits in int
	runtime.KeepAlive(f)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, syscall.EWOULDBLOCK), errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
		return false, nil
	default:
		return false, err
	}
}

func unlockFile(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // G115: fd fits in int
	runtime.KeepAlive(f)
	return err
}
