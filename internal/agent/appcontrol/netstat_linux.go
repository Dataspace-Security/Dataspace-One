//go:build linux

package appcontrol

import (
	"os"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// ReadNetwork reads the kernel's TCP tables.
func ReadNetwork() ([]protocol.Listener, []protocol.Connection, bool) {
	var rows []sockRow
	ok := false
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		ok = true
		rows = append(rows, ParseProcNetTCP(string(b))...)
	}
	l, c := summarise(rows)
	return l, c, ok
}
