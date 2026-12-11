//go:build linux

package agent

import (
	"context"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// OpenSocketPath is where the agent listens for "open an encrypted file".
// World-connectable on purpose: any person signed in to a managed device may
// open the workspace's encrypted files; who did is recorded.
var OpenSocketPath = "/run/dssone/open.sock"

func (a *Agent) openSocketLoop(ctx context.Context) {
	if a.fileKeys == nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(OpenSocketPath), 0o755); err != nil { // #nosec G301 -- users must reach the socket
		a.log.Warn("encrypted files cannot be opened on this device", "err", err)
		return
	}
	_ = os.Remove(OpenSocketPath)
	ln, err := net.Listen("unix", OpenSocketPath)
	if err != nil {
		a.log.Warn("encrypted files cannot be opened on this device", "err", err)
		return
	}
	_ = os.Chmod(OpenSocketPath, 0o666) // #nosec G302 -- users must reach the socket; the peer is identified by the kernel
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	limit := newPeerLimiter(maxOpensPerUser)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		uc := c.(*net.UnixConn)
		uid, ok := peerUID(uc)
		if !ok {
			// Every opening is recorded against the person the kernel
			// names; one it cannot name is not served.
			a.log.Warn("refused an encrypted-file open: the peer's credentials could not be read")
			uc.Close()
			continue
		}
		if !limit.acquire(uid) {
			a.log.Warn("refused an encrypted-file open: too many at once from one user", "uid", uid, "max", maxOpensPerUser)
			uc.Close()
			continue
		}
		go func() {
			defer limit.release(uid)
			a.serveOpen(uc, userName(uid))
		}()
	}
}

// peerUID is the connecting process's uid, from SO_PEERCRED.
func peerUID(c *net.UnixConn) (string, bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return "", false
	}
	var cred *unix.Ucred
	if err := raw.Control(func(fd uintptr) {
		cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) // #nosec G115 -- a socket descriptor
	}); err != nil || cred == nil {
		return "", false
	}
	return strconv.FormatUint(uint64(cred.Uid), 10), true
}

func userName(uid string) string {
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return "uid " + uid
}

func dialOpen(path string) (net.Conn, error) { return net.Dial("unix", path) }
