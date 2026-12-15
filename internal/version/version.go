// Package version reports build information injected at link time.
package version

import (
	"fmt"
	"runtime"
)

// Set via -ldflags "-X meshvpn.local/core/internal/version.Version=...".
var (
	Version = "dev"
	Commit  = "unknown"
)

// String returns a one-line human readable build description.
func String(component string) string {
	return fmt.Sprintf("%s %s (%s) %s/%s %s",
		component, Version, Commit, runtime.GOOS, runtime.GOARCH, runtime.Version())
}
