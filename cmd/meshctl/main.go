// meshctl is the MeshVPN admin CLI: it holds the admin keys and signs operations.
package main

import (
	"os"

	"meshvpn.local/core/internal/meshctl"
)

func main() {
	os.Exit(meshctl.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
