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

// Limit retries when the directory or lock pathname disappears or changes
// during acquisition. Waiting on a held lock is governed by ctx separately.
const maxStateLockAttempts = 8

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

	for range maxStateLockAttempts {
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

		// During rollback the config disappears before the lock. A command
		// arriving after the lock is deleted must leave the empty directory
		// removable. Restored and older workspaces may have only the config.
		f, err := openStateLock(ctx, lockPath, createDir, createDir)
		if !createDir && errors.Is(err, os.ErrNotExist) {
			if _, err = os.Stat(filepath.Join(cleanDir, "config.json")); err == nil {
				f, err = openStateLock(ctx, lockPath, false, true)
			}
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if info, e := os.Lstat(cleanDir); e == nil && info.Mode()&os.ModeSymlink != 0 {
					if _, e := os.Stat(cleanDir); errors.Is(e, os.ErrNotExist) {
						return nil, false, fmt.Errorf("state directory %s is a dangling symlink: %w", dir, e)
					}
				}
				if createDir {
					continue // another init may have rolled back
				}
				return nil, false, fmt.Errorf("workspace not initialized at %s (run 'meshctl init' first): %w", dir, err)
			}
			return nil, false, fmt.Errorf("open state lock %s: %w", lockPath, err)
		}
		fi, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, false, fmt.Errorf("stat state lock: %w", err)
		}
		if !fi.Mode().IsRegular() {
			_ = f.Close()
			return nil, false, fmt.Errorf("state lock %s must be a regular file", lockPath)
		}

		if err := acquireLockFile(ctx, f, exclusive); err != nil {
			_ = f.Close()
			return nil, false, fmt.Errorf("lock state directory %s: %w", dir, err)
		}

		info, err := os.Lstat(lockPath)
		if err == nil && info.Mode().IsRegular() && os.SameFile(fi, info) {
			return sync.OnceFunc(func() {
				_ = unlockFile(f)
				_ = f.Close()
			}), createdDir, nil
		}

		_ = unlockFile(f)
		_ = f.Close()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, false, fmt.Errorf("verify state lock: %w", err)
		}
	}
	return nil, false, fmt.Errorf("cannot acquire state lock %s: directory or lock file repeatedly missing or replaced", lockPath)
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
