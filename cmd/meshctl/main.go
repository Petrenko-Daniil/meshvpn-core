// meshctl is the MeshVPN admin CLI: it holds the admin keys and signs operations.
package main

import (
	"flag"
	"fmt"
	"os"

	"meshvpn.local/core/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("meshctl"))
		return
	}
	fmt.Fprintln(os.Stderr, "meshctl: not implemented yet")
	os.Exit(2)
}
