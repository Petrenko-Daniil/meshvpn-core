package meshctl

import (
	"context"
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
// advisory lock on the state directory, respecting ctx cancellation. The
// returned unlock function is idempotent. Callers must not acquire the lock
// again in the same process while holding it.
func lockStateDirContext(ctx context.Context, dir string, exclusive bool) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("lock state directory %s: %w", dir, err)
	}
	f, err := os.OpenFile(filepath.Join(dir, stateLockName), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: fixed name in the state directory
	if err != nil {
		return nil, fmt.Errorf("open state lock: %w", err)
	}
	if ctx.Done() == nil {
		if err := lockFile(f, exclusive); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("lock state directory %s: %w", dir, err)
		}
	} else {
		if err := lockFileWithContext(ctx, f, exclusive); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("lock state directory %s: %w", dir, err)
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = unlockFile(f)
			_ = f.Close()
		})
	}, nil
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
