package verdict

import (
	"errors"
	"fmt"
)

// Portable half of the macOS socket listener. No build tag: nothing here
// touches the OS, so a unit test can cover it on any platform.
//
// User-mode half. The extension that connects is source in deploy/shims/macos
// and has never been built, signed or loaded.

// ErrUnsafeSocketDir means the directory that would hold the verdict socket
// cannot be trusted, so the listener refuses to start.
var ErrUnsafeSocketDir = errors.New("verdict: socket directory is not safe")

// dirInfo is what the directory check needs to know, taken from Lstat so a
// symlink is reported as a symlink rather than followed.
type dirInfo struct {
	IsDir     bool
	IsSymlink bool
	UID       uint32
}

// dirLstater abstracts Lstat plus owner lookup.
type dirLstater interface {
	LstatDir(path string) (dirInfo, error)
}

// checkSocketDir refuses a directory that is not a real directory, is a
// symlink, or is not owned by root. A directory a non-root user controls would
// let them swap the socket and answer "allow" to the shim.
func checkSocketDir(fs dirLstater, dir string) error {
	info, err := fs.LstatDir(dir)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrUnsafeSocketDir, dir, err)
	}
	switch {
	case info.IsSymlink:
		return fmt.Errorf("%w: %s is a symlink", ErrUnsafeSocketDir, dir)
	case !info.IsDir:
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeSocketDir, dir)
	case info.UID != 0:
		return fmt.Errorf("%w: %s is owned by uid %d, not root", ErrUnsafeSocketDir, dir, info.UID)
	}
	return nil
}

// peerAllowed reports whether a connecting peer may talk to the verdict
// socket. Only root: the system extension runs as root.
func peerAllowed(uid uint32) bool { return uid == 0 }
