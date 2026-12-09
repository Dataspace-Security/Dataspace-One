//go:build !windows

package fileowner

import (
	"os"
	"os/user"
	"strconv"
	"syscall"
)

func lookup(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	uid := strconv.FormatUint(uint64(st.Uid), 10)
	return cached("uid:"+uid, func() string {
		if u, err := user.LookupId(uid); err == nil && u.Username != "" {
			return u.Username
		}
		return uid
	})
}
