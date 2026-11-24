//go:build darwin

package verdict

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// User-mode half. The extension that connects is source in deploy/shims/macos
// and has never been built, signed or loaded.
// UNVERIFIED: never compiled or run on macOS.

// SocketPath is where the Endpoint Security system extension connects.
const SocketPath = "/var/run/dssone/verdict.sock"

// PipeName is the channel name shim.go logs; on macOS it is the socket path.
const PipeName = SocketPath

type osLstater struct{}

func (osLstater) LstatDir(path string) (dirInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return dirInfo{}, err
	}
	info := dirInfo{
		IsDir:     fi.IsDir(),
		IsSymlink: fi.Mode()&os.ModeSymlink != 0,
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		info.UID = st.Uid
	} else {
		info.UID = ^uint32(0) // unknown owner is never root
	}
	return info, nil
}

// Listen opens the verdict socket.
//
// The directory must be a real root-owned directory (a user-owned or symlinked
// directory would let a local user substitute the socket). A socket that
// already answers is treated as squatting and refused, as the Windows listener
// does for its pipe; a stale file nobody answers on is removed. Connections
// from any uid other than 0 are dropped.
func Listen() (net.Listener, error) {
	dir := filepath.Dir(SocketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("verdict: create %s: %w", dir, err)
	}
	if err := checkSocketDir(osLstater{}, dir); err != nil {
		return nil, err
	}

	if _, err := os.Lstat(SocketPath); err == nil {
		if c, derr := net.DialTimeout("unix", SocketPath, time.Second); derr == nil {
			_ = c.Close()
			return nil, fmt.Errorf("verdict: %s is already in use (squatting?)", SocketPath)
		}
		if rerr := os.Remove(SocketPath); rerr != nil {
			return nil, fmt.Errorf("verdict: remove stale %s: %w", SocketPath, rerr)
		}
	}

	ln, err := net.Listen("unix", SocketPath)
	if err != nil {
		return nil, fmt.Errorf("verdict: listen on %s: %w", SocketPath, err)
	}
	if err := os.Chmod(SocketPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("verdict: chmod %s: %w", SocketPath, err)
	}
	return &peerCheckListener{Listener: ln}, nil
}

// peerCheckListener drops connections from non-root peers. Accept never
// returns an error for a refused peer, so Serve keeps running.
type peerCheckListener struct {
	net.Listener
}

func (l *peerCheckListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, perr := peerUID(c)
		if perr != nil || !peerAllowed(uid) {
			slog.Warn("verdict: refusing non-root peer on socket", "uid", uid, "err", perr)
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

func peerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		uid  = ^uint32(0)
		serr error
	)
	if cerr := raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if e != nil {
			serr = e
			return
		}
		uid = cred.Uid
	}); cerr != nil {
		return uid, cerr
	}
	return uid, serr
}
