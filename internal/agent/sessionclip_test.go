package agent_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// A copy in a person's session (dssone-session on Windows) is decided by the
// agent: restricted data is blocked so the helper clears the clipboard, the
// person is told why, ordinary text is left alone, and the block is reported
// under the account the channel named.
func TestSessionClipboardCopyIsBlockedAndReported(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)
	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	a := h.start(t, cfg)
	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool { return a.BundleVersion() > 0 })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = a.ServeSession(ctx, ln, `CORP\priya`) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	conn := sessionipc.NewConn(c)
	ask := func(seq uint32, text string) sessionipc.Message {
		t.Helper()
		if err := conn.Write(sessionipc.Message{Type: sessionipc.TypeCopy, Seq: seq, Text: text, Foreground: "notepad.exe"}); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		m, err := conn.Read()
		if err != nil {
			t.Fatal(err)
		}
		if m.Type != sessionipc.TypeVerdict || m.Seq != seq {
			t.Fatalf("reply %+v", m)
		}
		return m
	}

	if m := ask(41, "lunch at one?"); m.Block {
		t.Fatalf("ordinary text blocked: %+v", m)
	}
	m := ask(42, "Aadhaar "+synthAadhaar(t))
	if !m.Block || m.Notice == "" {
		t.Fatalf("restricted copy not blocked: %+v", m)
	}

	waitFor(t, "the clipboard block to reach the control plane", 20*time.Second, func() bool {
		for _, e := range h.events(t) {
			if e.Channel == "clipboard" && e.Enforced && e.ActorUser == `CORP\priya` {
				return true
			}
		}
		return false
	})
}
