package meshctl

import (
	"fmt"
	"os"
	"path/filepath"
)

// stateLockName is the lock file inside the state directory. Backups skip it.
const stateLockName = ".meshctl.lock"

// lockStateDir takes an exclusive advisory lock on the state directory and
// returns the function that releases it. The lock is held for the whole
// load-modify-save of a command, so two meshctl processes cannot both load
// config.json and overwrite each other's changes. It blocks until the lock is
// free. The caller must not call it again while the lock is held in the same
// process: the lock is per open file, so that would deadlock.
func lockStateDir(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, stateLockName), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: fixed name in the state directory
	if err != nil {
		return nil, fmt.Errorf("open state lock: %w", err)
	}
	if err := lockFileExclusive(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock state directory %s: %w", dir, err)
	}
	return func() {
		_ = unlockFile(f)
		_ = f.Close()
	}, nil
}
