// Package sessionhelper is dssone-session's work in a person's own session:
// watch their clipboard, ask the agent about each copy over the session
// channel (internal/sessionipc), and clear a copy the agent blocks, telling
// the person why.
//
// The agent decides and records; this process holds no policy and decides
// nothing. While the agent cannot be reached, copies are not checked: DLP
// fails open, and the helper reconnects every few seconds.
//
// The limit, stated plainly: the check runs after the copy. A paste made in
// the moment between copying and the agent's answer (normally well under a
// second; the clipboard is polled every 250 ms) gets through, and that copy
// is still reported.
package sessionhelper

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// ErrUnsupportedText is why New returns nil off Windows.
const ErrUnsupportedText = "dssone-session watches the clipboard on Windows only"

// Clipboard is the session's clipboard.
type Clipboard interface {
	Seq() uint32
	Text() ([]byte, bool)
	Foreground() string
	// ClearIf empties the clipboard only while it still holds the copy
	// made at seq.
	ClearIf(seq uint32) bool
}

// Helper watches one session's clipboard.
type Helper struct {
	Clip   Clipboard
	Dial   func() (net.Conn, error)
	Notify func(notice string)
	Log    *slog.Logger
	// Poll and Retry default to 250 ms and 5 s.
	Poll  time.Duration
	Retry time.Duration
}

// Run serves until ctx ends, reconnecting to the agent as needed.
func (h *Helper) Run(ctx context.Context) error {
	if h.Poll == 0 {
		h.Poll = 250 * time.Millisecond
	}
	if h.Retry == 0 {
		h.Retry = 5 * time.Second
	}
	if h.Log == nil {
		h.Log = slog.Default()
	}
	for ctx.Err() == nil {
		c, err := h.Dial()
		if err != nil {
			h.Log.Debug("agent not reachable; copies are not checked until it is", "err", err)
		} else {
			h.Log.Info("connected to the agent")
			h.serve(ctx, c)
			h.Log.Info("disconnected from the agent")
		}
		select {
		case <-ctx.Done():
		case <-time.After(h.Retry):
		}
	}
	return nil
}

// serve watches the clipboard over one connection until it breaks.
func (h *Helper) serve(ctx context.Context, c net.Conn) {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer c.Close()
	conn := sessionipc.NewConn(c)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			m, err := conn.Read()
			if err != nil {
				return
			}
			if m.Type != sessionipc.TypeVerdict || !m.Block {
				continue
			}
			if h.Clip.ClearIf(m.Seq) {
				h.Log.Info("cleared a blocked copy from the clipboard")
				if h.Notify != nil {
					h.Notify(m.Notice)
				}
			}
		}
	}()
	go func() {
		<-cctx.Done()
		c.Close()
	}()

	last := h.Clip.Seq()
	t := time.NewTicker(h.Poll)
	defer t.Stop()
	for {
		select {
		case <-cctx.Done():
			wg.Wait()
			return
		case <-t.C:
		}
		seq := h.Clip.Seq()
		if seq == last || seq == 0 {
			continue
		}
		last = seq
		text, ok := h.Clip.Text()
		if !ok || len(text) == 0 {
			continue // an image, files, a private format: nothing to read
		}
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := conn.Write(sessionipc.Message{
			Type: sessionipc.TypeCopy, Seq: seq,
			Text: sessionipc.Clip(string(text)), Foreground: h.Clip.Foreground(),
		}); err != nil {
			cancel()
		}
	}
}

// OneAtATime wraps a notifier so a burst of blocks shows one notice, not a
// stack of them.
func OneAtATime(show func(string)) func(string) {
	var mu sync.Mutex
	busy := false
	return func(msg string) {
		mu.Lock()
		if busy {
			mu.Unlock()
			return
		}
		busy = true
		mu.Unlock()
		go func() {
			show(msg)
			mu.Lock()
			busy = false
			mu.Unlock()
		}()
	}
}
