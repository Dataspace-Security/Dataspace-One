//go:build !windows

package githook

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// SecureHooksDir prepares the hooks directory off Windows: created 0755
// (every git user must be able to read and execute the hooks in it), and an
// existing directory is accepted only when it is a real directory nobody
// else controls -- a directory a standard user created first could hold a
// planted hook that runs on every commit and push, so it is refused rather
// than served.
func SecureHooksDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- the shared git hooks directory must be readable by every user's git
		return fmt.Errorf("githook: create %s: %w", dir, err)
	}
	// Lstat, so a symlink planted at this name is seen as one, not followed.
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("githook: %s: %w", dir, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("githook: refusing %s: it is not a directory; remove it and run the installer again", dir)
	}
	if owner, ok := ownerOf(fi); ok && owner != 0 && owner != os.Geteuid() {
		return fmt.Errorf("githook: refusing %s: it is owned by uid %d, not %d (the agent) or root; "+
			"remove it and run the installer again", dir, owner, os.Geteuid())
	}
	// Ours: a mode left by an earlier install is corrected rather than
	// refused, as the DACL is on Windows.
	if fi.Mode().Perm()&^0o755 != 0 {
		if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- the shared git hooks directory must be readable by every user's git
			return fmt.Errorf("githook: set the mode of %s: %w", dir, err)
		}
	}
	return nil
}

func ownerOf(fi fs.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
