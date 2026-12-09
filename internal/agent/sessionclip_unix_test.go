//go:build linux || darwin

package agent_test

import (
	"os/user"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// The real session socket on Linux and macOS: the helper connects, the kernel
// names who it is, a restricted copy is blocked and reported under that
// person, and ordinary text is left alone.
func TestTheSessionSocketBlocksACopyUnderTheKernelsName(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)
	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	a := h.start(t, cfg)
	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool { return a.BundleVersion() > 0 })

	var conn *sessionipc.Conn
	waitFor(t, "the session socket", 10*time.Second, func() bool {
		for _, ep := range browser.NamedEndpoints(cfg.DataDir, sessionipc.SocketName) {
			if c, err := browser.DialEndpoint(ep, time.Second); err == nil {
				t.Cleanup(func() { c.Close() })
				conn = sessionipc.NewConn(c)
				return true
			}
		}
		return false
	})
	ask := func(seq uint32, text string) sessionipc.Message {
		t.Helper()
		if err := conn.Write(sessionipc.Message{Type: sessionipc.TypeCopy, Seq: seq, Text: text}); err != nil {
			t.Fatal(err)
		}
		m, err := conn.Read()
		if err != nil || m.Seq != seq {
			t.Fatalf("reply %+v %v", m, err)
		}
		return m
	}
	if m := ask(1, "see you at lunch"); m.Block {
		t.Fatal("ordinary text blocked")
	}
	if m := ask(2, "Aadhaar "+synthAadhaar(t)); !m.Block || m.Notice == "" {
		t.Fatalf("restricted copy not blocked: %+v", m)
	}
	me, _ := user.Current()
	waitFor(t, "the block, under this account", 20*time.Second, func() bool {
		for _, e := range h.events(t) {
			if e.Channel == "clipboard" && e.Enforced && e.ActorUser == me.Username {
				return true
			}
		}
		return false
	})
}
