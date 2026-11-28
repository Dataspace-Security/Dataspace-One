//go:build linux || darwin

package quietfim

import (
	"io/fs"
	"os/user"
	"strconv"
	"syscall"
)

// fileOwner is the login name owning a file, or its uid when the name does
// not resolve.
func fileOwner(fi fs.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	uid := strconv.FormatUint(uint64(st.Uid), 10)
	if u, err := user.LookupId(uid); err == nil && u.Username != "" {
		return u.Username
	}
	return "uid " + uid
}
