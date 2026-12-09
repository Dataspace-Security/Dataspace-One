//go:build windows

package agent

import (
	"context"
	"net"
	"time"

	"github.com/Microsoft/go-winio"

	"github.com/dataspace-security/dssone/internal/agent/browser"
)

// OpenSocketPath is the named pipe the agent listens on for "open an
// encrypted file". Any signed-in person may connect (authenticated users,
// read and write); who did is read from the client process's token and
// recorded. The pipe is created first-instance only, so a user who claims
// the name before the agent starts makes opening fail rather than answer.
//
// Not verified on Windows: this compiles and vets for windows/amd64 on every
// change. See docs/AGENT.md.
var OpenSocketPath = `\\.\pipe\dataspace-dlp-open`

func (a *Agent) openSocketLoop(ctx context.Context) {
	if a.fileKeys == nil {
		return
	}
	ln, err := winio.ListenPipe(OpenSocketPath, &winio.PipeConfig{
		// SY: SYSTEM, BA: Administrators, AU: authenticated users.
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)",
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
	if err != nil {
		a.log.Warn("encrypted files cannot be opened on this device", "err", err)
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
			// An opening nobody can be named for is refused, never
			// recorded as the service account.
			a.log.Warn("open request refused: could not identify the caller", "err", err)
			c.Close()
			continue
		}
		go a.serveOpen(c, who)
	}
}

func dialOpen(name string) (net.Conn, error) {
	return browser.DialTrustedPipe(name, 5*time.Second)
}
