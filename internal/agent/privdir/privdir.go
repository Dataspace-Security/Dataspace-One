// Package privdir makes the agent's private directories owner-only.
//
// os.MkdirAll(dir, 0o700) leaves a directory that already exists as it is:
// one an installer, an older version or a person created 0755 stays readable
// to everyone, though what the agent keeps in it (the event spool, the
// quarantine vault, update state, script ledgers) assumes nobody else can
// list or read it. Ensure creates the directory owner-only and tightens one
// that exists.
package privdir

import (
	"errors"
	"fmt"
	"os"
	"runtime"
)

// Mode is the permission of a private directory.
const Mode os.FileMode = 0o700

// Ensure creates dir (and its parents) owner-only, and removes group and
// other access from dir itself when it already existed with them. A symlink
// at dir (an administrator's choice of where the data lives) is left as it
// is: nothing is chmodded through it. On Windows, where permissions are ACLs and Chmod only
// toggles read-only, it is MkdirAll.
func Ensure(dir string) error {
	if err := os.MkdirAll(dir, Mode); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	if !fi.IsDir() {
		return fmt.Errorf("privdir: %s is not a directory", dir)
	}
	if fi.Mode().Perm()&0o077 == 0 {
		return nil
	}
	if err := os.Chmod(dir, fi.Mode().Perm()&^0o077); err != nil {
		return errors.Join(fmt.Errorf("privdir: could not make %s owner-only", dir), err)
	}
	return nil
}
