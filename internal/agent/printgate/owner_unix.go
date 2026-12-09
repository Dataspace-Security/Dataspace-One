//go:build !windows

package printgate

import (
	"os"
	"syscall"
)

// keepOwner gives path the owner and group fi had (CUPS reads its spool
// files as root:lp).
func keepOwner(path string, fi os.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(path, int(st.Uid), int(st.Gid))
	}
}
