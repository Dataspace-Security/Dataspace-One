package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// defaultClipboardNotice is what the person is told when a copy is stopped
// and the policy has no message of its own.
const defaultClipboardNotice = "This copy contained information your organisation does not allow to be copied, so the clipboard was cleared."

// serveSession answers one dssone-session connection: each clipboard copy in
// that person's session is decided and recorded like any other observation,
// and the verdict goes back so the helper can clear the clipboard. who is the
// account the kernel names for the helper's process, never anything the
// helper says.
func (a *Agent) serveSession(ctx context.Context, c net.Conn, who string) {
	defer c.Close()
	conn := sessionipc.NewConn(c)
	for {
		_ = c.SetReadDeadline(time.Time{})
		m, err := conn.Read()
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				a.log.Debug("session helper connection ended", "user", who, "err", err)
			}
			return
		}
		if m.Type != sessionipc.TypeCopy || m.Text == "" {
			continue
		}
		reply := a.judgeSessionCopy(ctx, m, who)
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := conn.Write(reply); err != nil {
			return
		}
	}
}

// judgeSessionCopy decides one copy and returns the answer for the helper.
// A copy that cannot be decided is let stand (DLP fails open), and the
// failure is logged as any other evaluation failure is.
func (a *Agent) judgeSessionCopy(ctx context.Context, m sessionipc.Message, who string) sessionipc.Message {
	channel := collector.ChannelClipboard
	if collectors.IsAIDesktopProcess(m.Foreground, collectors.DefaultAIDesktopProcesses) || collectors.IsLocalModelProcess(m.Foreground) {
		channel = collector.ChannelAIPrompt
	}
	text := sessionipc.Clip(m.Text)
	obs := collector.Observation{
		Channel:     channel,
		Operation:   collector.OpCopyOut,
		OccurredAt:  time.Now(),
		Actor:       collector.Actor{User: who, Process: m.Foreground},
		Object:      collector.Object{Size: int64(len(text))},
		Destination: collector.Destination{Kind: "internal"},
		Inline:      []byte(text),
	}
	reply := sessionipc.Message{Type: sessionipc.TypeVerdict, Seq: m.Seq}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := a.decideAndRecord(dctx, obs, "clipboard")
	if err != nil {
		a.evalFailed(obs, err)
		return reply
	}
	if result.Applied && result.Verdict.Blocks() {
		reply.Block = true
		reply.Notice = result.Message
		if reply.Notice == "" {
			reply.Notice = defaultClipboardNotice
		}
	}
	return reply
}

// ServeSession serves the session channel over ln, naming every connection
// as who. For tests, like ServeBrowser: the shipping listener is the Windows
// pipe, which names the caller from its token.
func (a *Agent) ServeSession(ctx context.Context, ln net.Listener, who string) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go a.serveSession(ctx, c, who)
	}
}
