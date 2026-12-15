// meshd is the MeshVPN server daemon (authority and node roles).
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
		fmt.Println(version.String("meshd"))
		return
	}
	fmt.Fprintln(os.Stderr, "meshd: not implemented yet")
	os.Exit(2)
}
