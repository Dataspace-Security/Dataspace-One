//go:build darwin

package browser

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// peerCredentials asks the kernel who is on the other end of c: LOCAL_PEERCRED,
// which is what getpeereid(3) reads, and LOCAL_PEERPID for the process. The
// credentials are the ones the peer had when the connection was made.
func peerCredentials(c *net.UnixConn) (Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var cred *unix.Xucred
	var pid int
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if credErr == nil {
			// Best effort: the uid is what attribution rests on.
			pid, _ = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		}
	}); err != nil {
		return Peer{}, err
	}
	if credErr != nil {
		return Peer{}, fmt.Errorf("LOCAL_PEERCRED: %w", credErr)
	}
	// XUCRED_VERSION is 0; a different version is a layout this code does not
	// know how to read, and a misread uid is worse than none.
	if cred.Version != 0 {
		return Peer{}, fmt.Errorf("LOCAL_PEERCRED: unexpected xucred version %d", cred.Version)
	}
	return Peer{UID: cred.Uid, PID: int32(pid)}, nil
}
