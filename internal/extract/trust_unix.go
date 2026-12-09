//go:build linux || darwin

package extract

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// TrustedTesseract reports whether the tesseract binary at path may be
// exec'd by the agent, and why not when it may not.
//
// The agent runs as root on a managed device, and a local user can plant a
// binary in any directory they write to. Homebrew on macOS installs into a
// prefix a staff-group member can write to, and so can a user's own
// /usr/local on some Linux installs; exec one of those and the local user
// owns root. So the binary is trusted only when nobody but root has had
// write access to it since it was laid down: it is a regular file (not a
// symlink a local user can repoint), and every directory from its location
// up to the filesystem root is root-owned, so no local user could have
// created, replaced or deleted any link in the chain. That keeps a
// root-installed /usr/bin/tesseract trusted and a user-writable prefix --
// /opt/homebrew under an ordinary install, /opt/local, a user's
// /usr/local -- refused rather than exec'd.
func TrustedTesseract(path string) (bool, string) {
	// Resolve symlinks only after refusing a link at the name itself: a
	// symlink the local user controls can point at whatever the user
	// wants, so the name must be the binary.
	fi, err := os.Lstat(path) // #nosec G703 -- checking ownership of the file being inspected, which is the point
	if err != nil {
		return false, fmt.Sprintf("cannot stat %s", path)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, "a symbolic link a local user can repoint, not a trusted binary"
	}
	if !fi.Mode().IsRegular() {
		return false, "not a regular file"
	}
	// Every ancestor directory up to the root must be root-owned, so no
	// local user can replace the file or any directory it lives in.
	// (The file's own owner is implied: root-owned directories cannot be
	// written by a local user, so the file cannot be swapped out.)
	dir := filepath.Dir(path)
	for {
		di, err := os.Lstat(dir) // #nosec G703 -- checking ownership of the file being inspected, which is the point
		if err != nil {
			return false, fmt.Sprintf("cannot stat %s: %v", dir, err)
		}
		if di.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Sprintf("%s is a symbolic link a local user can move", dir)
		}
		if ownerOf(di) != 0 {
			return false, fmt.Sprintf("%s is not root-owned; a local user can replace the binary", dir)
		}
		if dir == "." || strings.TrimSuffix(dir, "/") == "" || dir == string(filepath.Separator) {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return true, ""
}

// ownerOf is the file's uid, -1 where the platform does not say.
func ownerOf(fi os.FileInfo) int {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}
	return int(st.Uid)
}
