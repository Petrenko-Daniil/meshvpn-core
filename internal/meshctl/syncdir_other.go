//go:build !windows

package meshctl

import "os"

func syncDir(dir string) {
	f, err := os.Open(dir) //nolint:gosec // G304: parent directory of target file
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}
