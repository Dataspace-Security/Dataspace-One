//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "dssone-setup is the Windows installer; on macOS open the .dmg, on Linux the .deb or .rpm")
	os.Exit(2)
}
