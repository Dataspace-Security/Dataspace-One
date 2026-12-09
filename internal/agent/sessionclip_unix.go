//go:build linux || darwin

package agent

import (
	"context"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// sessionLoop serves the session helpers (`dssone-agent session`, started in
// each signed-in person's desktop session by XDG autostart on Linux and a
// LaunchAgent on macOS) on a local socket beside the browser channel's. Each
// connection carries the kernel's word for who is on the other end
// (SO_PEERCRED, LOCAL_PEERCRED); a connection that cannot be identified is
// refused, never attributed to the service account.
func (a *Agent) sessionLoop(ctx context.Context) {
	ln, err := browser.ListenNamed(a.cfg.DataDir, sessionipc.SocketName)
	if err != nil {
		a.log.Warn("clipboard protection unavailable: could not open the session channel", "err", err)
		return
	}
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
		peer, ok := browser.PeerOf(c)
		if !ok || peer.User == "" {
			a.log.Warn("session helper refused: could not identify the caller")
			c.Close()
			continue
		}
		go a.serveSession(ctx, c, peer.User)
	}
}
