//go:build !windows

package appcontrol

import (
	"os"
	"syscall"
)

// rootOwnedNotShared: owned by root and writable by nobody else.
func rootOwnedNotShared(exe string) bool {
	fi, err := os.Stat(exe)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}
