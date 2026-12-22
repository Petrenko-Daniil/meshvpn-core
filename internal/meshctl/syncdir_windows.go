//go:build windows

package meshctl

// syncDir is a no-op on Windows because fsync on a directory handle fails with
// ERROR_ACCESS_DENIED.
func syncDir(string) {}
