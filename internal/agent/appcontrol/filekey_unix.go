//go:build unix

package appcontrol

import (
	"os"

	"golang.org/x/sys/unix"
)

func fileKey(f *os.File) (FileKey, bool) {
	sc, err := f.SyscallConn()
	if err != nil {
		return FileKey{}, false
	}
	var k FileKey
	var ok bool
	_ = sc.Control(func(fd uintptr) { k, ok = fdKey(int(fd)) })
	return k, ok
}

// fdKey keys the file open at fd (fstat: no path is looked up again).
func fdKey(fd int) (FileKey, bool) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return FileKey{}, false
	}
	return FileKey{
		Dev: uint64(st.Dev), Ino: uint64(st.Ino), // #nosec G115 -- identifiers, compared only
		Ctime: unix.TimespecToNsec(st.Ctim), Mtime: unix.TimespecToNsec(st.Mtim),
		Size: st.Size,
	}, true
}
