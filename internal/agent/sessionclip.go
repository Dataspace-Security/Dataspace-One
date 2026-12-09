package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/sessionhelper"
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
	var wmu sync.Mutex
	write := func(m sessionipc.Message) error {
		wmu.Lock()
		defer wmu.Unlock()
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.Write(m)
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go a.pushWatermark(sctx, who, write)
	for {
		_ = c.SetReadDeadline(time.Time{})
		m, err := conn.Read()
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				a.log.Debug("session helper connection ended", "user", who, "err", err)
			}
			return
		}
		if m.Type != sessionipc.TypeCopy || (m.Text == "" && !m.Image) {
			continue
		}
		reply := a.judgeSessionCopy(ctx, m, who)
		if err := write(reply); err != nil {
			return
		}
	}
}

// watermarkEvery is how often a session's watermark is looked at again.
var watermarkEvery = 30 * time.Second

// pushWatermark tells the helper what to show across the person's screen,
// when the connection opens and whenever that changes (a policy published
// or withdrawn).
func (a *Agent) pushWatermark(ctx context.Context, who string, write func(sessionipc.Message) error) {
	last := "" // the helper starts showing nothing
	for {
		text := a.screenWatermark(who)
		if text != last {
			if write(sessionipc.Message{Type: sessionipc.TypeWatermark, Watermark: text}) != nil {
				return
			}
			last = text
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(watermarkEvery):
		}
	}
}

// screenWatermark is the line a person's screen shows, or "" for none: a
// policy on the screenshot channel that applies to them, with watermark
// on. The helper adds the time.
func (a *Agent) screenWatermark(who string) string {
	b := a.cache.Bundle()
	if b == nil || !b.Names(policy.Screenshot) {
		return ""
	}
	d := policy.Evaluate(b, policy.Input{
		At: time.Now(), Channel: policy.Screenshot, Operation: "display",
		User: who, DeviceID: a.id.DeviceID, OS: runtime.GOOS,
	})
	if !d.Watermark {
		return ""
	}
	host, _ := os.Hostname()
	if who == "" {
		return host
	}
	return who + " · " + host
}

// judgeSessionCopy decides one copy and returns the answer for the helper.
// A copy that cannot be decided is let stand (DLP fails open), and the
// failure is logged as any other evaluation failure is.
func (a *Agent) judgeSessionCopy(ctx context.Context, m sessionipc.Message, who string) sessionipc.Message {
	obs := sessionCopyObservation(m, who)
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

// sessionCopyObservation is what a copy in a person's session is:
//
//   - an image with no text: a screen capture on the clipboard (Print
//     Screen, a snipping tool -- or any picture copied), on the screenshot
//     channel; its pixels are not sent, so only a rule with no data
//     condition matches it, and a Block clears it;
//   - text offered again because focus moved to a Remote Desktop client:
//     a paste into the remote session (rdp, paste_out);
//   - text copied inside a Remote Desktop client: data arriving from the
//     remote session onto this machine (rdp, clipboard_copy, internal);
//   - text copied in a session that is itself a Remote Desktop session: the
//     connected client can paste it (rdp, clipboard_copy, external);
//   - text copied in a desktop AI app: an AI prompt; anything else, the
//     clipboard.
func sessionCopyObservation(m sessionipc.Message, who string) collector.Observation {
	text := sessionipc.Clip(m.Text)
	obs := collector.Observation{
		Channel:     collector.ChannelClipboard,
		Operation:   collector.OpCopyOut,
		OccurredAt:  time.Now(),
		Actor:       collector.Actor{User: who, Process: m.Foreground},
		Object:      collector.Object{Size: int64(len(text))},
		Destination: collector.Destination{Kind: "internal"},
		Inline:      []byte(text),
	}
	switch {
	case m.Image && m.Text == "":
		obs.Channel, obs.Operation, obs.Inline = collector.ChannelScreenshot, "clipboard_image", nil
	case m.Target != "" && sessionhelper.IsRDPClient(m.Target):
		obs.Channel, obs.Operation = collector.ChannelRDP, collector.OpPasteOut
		obs.Actor.Process = m.Target
		obs.Destination = collector.Destination{Kind: "external", Domain: "remote desktop"}
	case sessionhelper.IsRDPClient(m.Foreground):
		obs.Channel = collector.ChannelRDP
		obs.Destination = collector.Destination{Kind: "internal", Domain: "remote desktop"}
	case m.Remote:
		obs.Channel = collector.ChannelRDP
		obs.Destination = collector.Destination{Kind: "external", Domain: "remote desktop client"}
	case collectors.IsAIDesktopProcess(m.Foreground, collectors.DefaultAIDesktopProcesses) || collectors.IsLocalModelProcess(m.Foreground):
		obs.Channel = collector.ChannelAIPrompt
	}
	return obs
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
