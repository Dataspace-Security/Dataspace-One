//go:build linux || darwin

package printgate

import (
	"os"
	"path/filepath"
	"runtime"
)

// Platform is the CUPS spooler where cupsd runs; ErrNoSpooler where it
// does not (a server with no printing).
func Platform(dataDir string) (Spooler, error) {
	socket, spool := "/run/cups/cups.sock", "/var/spool/cups"
	if runtime.GOOS == "darwin" {
		socket, spool = "/private/var/run/cupsd", "/private/var/spool/cups"
	}
	if _, err := os.Stat(socket); err != nil {
		if _, err := os.Stat("/var/run/cups/cups.sock"); err == nil {
			socket = "/var/run/cups/cups.sock"
		} else {
			return nil, ErrNoSpooler
		}
	}
	return NewCUPS(socket, spool, filepath.Join(dataDir, "print-holds.json")), nil
}
