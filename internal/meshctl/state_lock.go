package meshctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// stateLockName is the lock file inside the state directory. Backups skip it.
const stateLockName = ".meshctl.lock"

const stateLockRetryDelay = 20 * time.Millisecond

// lockStateDirContext acquires an exclusive (when exclusive is true) or shared
// advisory lock on an existing state directory, respecting ctx cancellation.
// The returned unlock function is idempotent. Callers must not acquire the lock
// again in the same process while holding it.
func lockStateDirContext(ctx context.Context, dir string, exclusive bool) (func(), error) {
	unlock, _, err := lockDirContext(ctx, dir, exclusive, false)
	return unlock, err
}

// lockInitDirContext creates the state directory if needed and acquires an
// exclusive advisory lock for init, verifying the locked descriptor still
// matches dir/.meshctl.lock on disk. createdDir reports whether this call
// created the directory.
func lockInitDirContext(ctx context.Context, dir string) (func(), bool, error) {
	return lockDirContext(ctx, dir, true, true)
}

func lockDirContext(ctx context.Context, dir string, exclusive, createDir bool) (func(), bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanDir := filepath.Clean(dir)
	lockPath := filepath.Join(cleanDir, stateLockName)

	for {
		if err := ctx.Err(); err != nil {
			return nil, false, fmt.Errorf("lock state directory %s: %w", dir, err)
		}

		createdDir := false
		if createDir {
			parent := filepath.Dir(cleanDir)
			if parent != "" && parent != cleanDir {
				if err := os.MkdirAll(parent, dirMode); err != nil {
					return nil, false, fmt.Errorf("create state dir: %w", err)
				}
			}
			if err := os.Mkdir(cleanDir, dirMode); err == nil {
				createdDir = true
			} else if !errors.Is(err, os.ErrExist) {
				return nil, false, fmt.Errorf("create state dir: %w", err)
			}
		}

		f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: fixed name in the state directory
		if err != nil {
			if createDir && errors.Is(err, os.ErrNotExist) {
				continue
			}
			if !createDir && errors.Is(err, os.ErrNotExist) {
				return nil, false, fmt.Errorf("workspace not initialized at %s (run 'meshctl init' first): %w", dir, err)
			}
			return nil, false, fmt.Errorf("open state lock: %w", err)
		}

		if err := acquireLockFile(ctx, f, exclusive); err != nil {
			_ = f.Close()
			return nil, false, fmt.Errorf("lock state directory %s: %w", dir, err)
		}

		fi, fErr := f.Stat()
		pi, pErr := os.Lstat(lockPath)
		if pErr == nil && pi.Mode()&os.ModeSymlink != 0 {
			_ = unlockFile(f)
			_ = f.Close()
			return nil, false, fmt.Errorf("state lock %s is a symlink", lockPath)
		}
		if fErr == nil && fi.IsDir() {
			_ = unlockFile(f)
			_ = f.Close()
			return nil, false, fmt.Errorf("state lock %s is a directory", lockPath)
		}
		if fErr == nil && pErr == nil && os.SameFile(fi, pi) {
			var once sync.Once
			return func() {
				once.Do(func() {
					_ = unlockFile(f)
					_ = f.Close()
				})
			}, createdDir, nil
		}

		_ = unlockFile(f)
		_ = f.Close()
	}
}

func acquireLockFile(ctx context.Context, f *os.File, exclusive bool) error {
	if ctx.Done() == nil {
		return lockFile(f, exclusive)
	}
	return lockFileWithContext(ctx, f, exclusive)
}

func lockFileWithContext(ctx context.Context, f *os.File, exclusive bool) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ok, err := tryLockFile(f, exclusive)
		if err != nil {
			return err
		}
		if ok {
			if err := ctx.Err(); err != nil {
				_ = unlockFile(f)
				return err
			}
			return nil
		}
		timer := time.NewTimer(stateLockRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
