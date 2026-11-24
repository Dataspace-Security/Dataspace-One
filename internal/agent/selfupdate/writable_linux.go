package selfupdate

import (
	"errors"
	"syscall"
)

// readOnlyDir reports whether dir sits on a read-only mount from this
// process's point of view. Under a unit with ProtectSystem=strict that is
// every directory not named in ReadWritePaths=, which is what a unit written
// by an agent from before the install directory was listed there looks like.
//
// Only EROFS counts: any other answer (the agent runs as root, so EACCES is
// unusual) leaves the swap to try and report what actually went wrong.
func readOnlyDir(dir string) bool {
	const wOK = 2
	return errors.Is(syscall.Access(dir, wOK), syscall.EROFS)
}
