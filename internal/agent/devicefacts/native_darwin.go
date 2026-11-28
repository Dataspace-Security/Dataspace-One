//go:build darwin

package devicefacts

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"time"
)

func nativeProbes() Probes {
	return Probes{
		// The owner of /dev/console is whoever is signed in at the screen;
		// root while the login window shows, which is nobody.
		User: func() string {
			fi, err := os.Stat("/dev/console")
			if err != nil {
				return ""
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || st.Uid == 0 {
				return ""
			}
			if u, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10)); err == nil {
				return u.Username
			}
			return ""
		},
		IP: localIP,
		Encryption: func() (string, string) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, "/usr/sbin/diskutil", "info", "-plist", "/").Output()
			if err != nil {
				return "", ""
			}
			return macEncryption(out)
		},
		Disk: func() (int64, int64, bool) {
			var st syscall.Statfs_t
			if err := syscall.Statfs("/", &st); err != nil {
				return 0, 0, false
			}
			bs := int64(st.Bsize)
			return int64(st.Bavail) * bs, int64(st.Blocks) * bs, true
		},
	}
}
