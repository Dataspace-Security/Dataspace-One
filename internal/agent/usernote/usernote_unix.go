//go:build unix

package usernote

import (
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func create(path string, data []byte, owner os.FileInfo) error {
	// The folder is opened without following a final symlink, and the note
	// is created relative to it: exclusive, never through a symlink.
	// A folder that is itself a symlink (~/Documents -> /data/docs) is
	// resolved once and the note goes into the folder it names, but is then
	// left root-owned: handing a file to the user in a folder reached through
	// a link they may control is what this package exists to avoid.
	folder := filepath.Dir(path)
	dir, err := unix.Open(folder, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ELOOP || err == unix.ENOTDIR {
		resolved, rerr := filepath.EvalSymlinks(folder)
		if rerr != nil {
			return &os.PathError{Op: "open", Path: folder, Err: err}
		}
		owner = nil
		dir, err = unix.Open(resolved, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return &os.PathError{Op: "open", Path: folder, Err: err}
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, filepath.Base(path), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(Mode))
	if err != nil {
		if err == unix.ELOOP { // a symlink where O_NOFOLLOW met it: the name is taken
			err = unix.EEXIST
		}
		return &os.PathError{Op: "create", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	if owner != nil {
		if st, ok := owner.Sys().(*syscall.Stat_t); ok {
			_ = f.Chown(int(st.Uid), int(st.Gid)) // fchown: best effort, root only
		}
	}
	_ = f.Chmod(Mode) // umask may have narrowed it
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = unix.Unlinkat(dir, filepath.Base(path), 0)
		return err
	}
	return f.Close()
}
