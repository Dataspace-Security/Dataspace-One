//go:build linux

package devicefacts

import (
	"os"
	"os/user"
	"syscall"
)

func nativeProbes() Probes {
	return Probes{
		User: func() string {
			return linuxSessionUser("/run/user", 1000, func(uid string) string {
				if u, err := user.LookupId(uid); err == nil {
					return u.Username
				}
				return ""
			})
		},
		IP: localIP,
		Encryption: func() (string, string) {
			f, err := os.Open("/proc/self/mounts")
			if err != nil {
				return "", ""
			}
			defer f.Close()
			return linuxEncryption(rootSource(f), "/sys", "/dev")
		},
		Disk: statfsRoot,
	}
}

func statfsRoot() (free, total int64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil {
		return 0, 0, false
	}
	bs := int64(st.Bsize)
	return int64(st.Bavail) * bs, int64(st.Blocks) * bs, true
}
