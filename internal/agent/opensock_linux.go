//go:build linux

package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/filecrypt"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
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
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go a.serveOpen(c.(*net.UnixConn))
	}
}

func peerUser(c *net.UnixConn) string {
	raw, err := c.SyscallConn()
	if err != nil {
		return ""
	}
	var cred *unix.Ucred
	_ = raw.Control(func(fd uintptr) {
		cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) // #nosec G115 -- a socket descriptor
	})
	if cred == nil {
		return ""
	}
	uid := strconv.FormatUint(uint64(cred.Uid), 10)
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return "uid " + uid
}

func (a *Agent) serveOpen(c *net.UnixConn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Minute))
	who := peerUser(c)
	h, err := filecrypt.Decrypt(frameWriter{c}, c, a.fileKeys)
	st := openStatus{OK: err == nil, Name: h.Name}
	switch {
	case errors.Is(err, filecrypt.ErrUnknownKey):
		st.Error = "this file was encrypted by another organisation, or with a key this device has not received yet"
	case errors.Is(err, filecrypt.ErrNotEncrypted):
		st.Error = "this is not a DSS ONE encrypted file"
	case err != nil:
		st.Error = "the file is damaged or was altered, so it was not opened"
	}
	_ = writeStatus(c, st)
	a.recordOpen(who, h, err)
}

// recordOpen reports each opening attempt: who, which file, whether it opened.
func (a *Agent) recordOpen(who string, h filecrypt.Header, err error) {
	id, _ := uuid.NewV7()
	ev := protocol.Event{
		Schema: protocol.Schema, EventID: id.String(), DeviceID: a.id.DeviceID,
		OccurredAt: time.Now().UTC(), Channel: "file", Operation: "decrypt",
		Actor:   protocol.Actor{User: who, Process: "dssone-agent open"},
		Object:  protocol.Object{Path: h.Name, Size: h.Size, SHA256: h.SHA256},
		Verdict: protocol.VerdictSummary{Action: "log"},
	}
	if err != nil {
		ev.Verdict.EncryptError = "open refused: " + err.Error()
	}
	if a.spool == nil {
		return
	}
	if serr := a.spool.Append(ev); serr != nil {
		a.dropped.Add(1)
	}
}
