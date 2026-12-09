//go:build windows

package agent

import (
	"context"

	"github.com/Microsoft/go-winio"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// sessionLoop serves dssone-session helpers until ctx ends. Any signed-in
// person's helper may connect (authenticated users, read and write); each
// connection is attributed to the account of its client process's token.
// First instance only, so a user who claims the name before the agent
// starts makes the channel fail rather than answer for it.
//
// Not verified on Windows: this compiles and vets for windows/amd64 on every
// change. See docs/AGENT.md.
func (a *Agent) sessionLoop(ctx context.Context) {
	ln, err := winio.ListenPipe(sessionipc.PipeName, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)",
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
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
		who, err := browser.PipeClientUser(c)
		if err != nil {
			a.log.Warn("session helper refused: could not identify the caller", "err", err)
			c.Close()
			continue
		}
		go a.serveSession(ctx, c, who)
	}
}
