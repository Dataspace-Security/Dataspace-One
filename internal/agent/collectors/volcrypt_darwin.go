//go:build darwin

package collectors

import (
	"context"
	"os/exec"
	"time"
)

// volumeEncrypted asks diskutil whether the volume mounted at root is
// encrypted: true, false, or nil when it cannot tell. Once per volume, when
// it is first seen. diskutil is called by its full path, never a PATH
// lookup, and the mount point is passed as one argument, never through a
// shell.
//
// Verification status: the parser (ParseDiskutilInfo) is tested against a
// plist fixture on every platform; the call has not been run on a Mac by
// this project (there is no macOS agent release yet).
func volumeEncrypted(root string) *bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/diskutil", "info", "-plist", root).Output()
	if err != nil {
		return nil
	}
	return ParseDiskutilInfo(out).Encrypted
}
