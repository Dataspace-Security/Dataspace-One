//go:build unix

package quietfim

import (
	"os"
	"syscall"
)

// OpenRegular opens path for reading only if it is a regular file, and never
// blocks doing so: O_NONBLOCK makes opening a FIFO (or a device) return at
// once instead of waiting for a writer, O_NOFOLLOW refuses a symlink swapped
// in after the caller's Lstat, and the opened file's own Stat decides. A
// watched directory is writable by whoever the watch is about, so whatever
// they put there must not hang the monitor while it holds its lock.
func OpenRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, errNotRegular
	}
	return f, nil
}
