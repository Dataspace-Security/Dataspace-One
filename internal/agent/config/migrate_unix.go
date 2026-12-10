//go:build !windows

package config

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// crossDevice reports a rename refused because the two paths are on
// different file systems.
func crossDevice(err error) bool { return errors.Is(err, syscall.EXDEV) }

// copyMeta gives the copy the original's mode and owner: the data folder is
// root's alone (0700) and must stay so.
func copyMeta(src, dst string, info fs.FileInfo) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := os.Lchown(dst, int(st.Uid), int(st.Gid)); err != nil && !errors.Is(err, fs.ErrPermission) {
			return err
		}
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil
	}
	return os.Chmod(dst, info.Mode().Perm())
}
