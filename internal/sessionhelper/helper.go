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

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// Clipboard is the session's clipboard.
type Clipboard interface {
	Seq() uint32
	Text() ([]byte, bool)
	Foreground() string
	// ClearIf empties the clipboard only while it still holds the copy
	// made at seq.
	ClearIf(seq uint32) bool
}

// Imager is a clipboard that can tell an image is on it (a screen capture
// copied with Print Screen or a snipping tool). Optional.
type Imager interface {
	HasImage() bool
}

// RemoteSession is a clipboard that knows whether its session is a Remote
// Desktop session. Optional.
type RemoteSession interface {
	Remote() bool
}

// Overlay shows a line across the screen, always on top and letting every
// click through: the screen watermark. Show is called with the text to show
// (the overlay adds the time) and again when it changes; Hide takes it down.
type Overlay interface {
	Show(text string)
	Hide()
}

// Helper watches one session's clipboard.
type Helper struct {
	Clip   Clipboard
	Dial   func() (net.Conn, error)
	Notify func(notice string)
	Log    *slog.Logger
	// Overlay draws the screen watermark when the agent asks; nil where the
	// desktop has none.
	Overlay Overlay
	// Poll and Retry default to 250 ms and 5 s.
	Poll  time.Duration
	Retry time.Duration
	// FocusEvery is how many polls apart the foreground app is read to
	// notice focus moving to a Remote Desktop client (default 1; a desktop
	// whose foreground costs a process start reads it less often).
	FocusEvery int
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
			if m.Type == sessionipc.TypeWatermark {
				h.watermark(m.Watermark)
				continue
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
		// No agent, no policy: take the watermark down until it says again.
		h.watermark("")
	}()

	remote := false
	if r, ok := h.Clip.(RemoteSession); ok {
		remote = r.Remote()
	}
	every := h.FocusEvery
	if every <= 0 {
		every = 1
	}
	send := func(m sessionipc.Message) {
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := conn.Write(m); err != nil {
			cancel()
		}
	}

	last := h.Clip.Seq()
	var copiedIn string // the foreground when the clipboard's text was copied
	var offered uint32  // the copy last offered to a Remote Desktop client
	lastFocus := ""
	tick := 0
	t := time.NewTicker(h.Poll)
	defer t.Stop()
	for {
		select {
		case <-cctx.Done():
			wg.Wait()
			return
		case <-t.C:
		}
		tick++
		seq := h.Clip.Seq()
		if seq != last && seq != 0 {
			last = seq
			fg := h.Clip.Foreground()
			lastFocus = fg
			text, ok := h.Clip.Text()
			if !ok || len(text) == 0 {
				copiedIn = ""
				// No text: an image is a screen capture on the clipboard
				// (Print Screen); files and private formats are not read.
				if im, ok := h.Clip.(Imager); ok && im.HasImage() {
					send(sessionipc.Message{Type: sessionipc.TypeCopy, Seq: seq, Image: true, Foreground: fg, Remote: remote})
				}
				continue
			}
			copiedIn = fg
			send(sessionipc.Message{
				Type: sessionipc.TypeCopy, Seq: seq,
				Text: sessionipc.Clip(string(text)), Foreground: fg, Remote: remote,
			})
			continue
		}
		if tick%every != 0 || seq == 0 {
			continue
		}
		// Focus moving to a Remote Desktop client with text on the
		// clipboard that was copied here: the next paste sends it into the
		// remote session. Offer it again, once, for that.
		fg := h.Clip.Foreground()
		if fg == lastFocus {
			continue
		}
		lastFocus = fg
		if !IsRDPClient(fg) || IsRDPClient(copiedIn) || offered == seq {
			continue
		}
		text, ok := h.Clip.Text()
		if !ok || len(text) == 0 {
			continue
		}
		offered = seq
		send(sessionipc.Message{
			Type: sessionipc.TypeCopy, Seq: seq, Text: sessionipc.Clip(string(text)),
			Foreground: copiedIn, Target: fg, Remote: remote,
		})
	}
}

// watermark shows or hides the screen watermark.
func (h *Helper) watermark(text string) {
	if h.Overlay == nil {
		return
	}
	if text == "" {
		h.Overlay.Hide()
		return
	}
	h.Overlay.Show(text)
}

// IsRDPClient reports whether an executable is a Remote Desktop client: the
// same table the app-channel sensors use (verdict.SenderOf).
func IsRDPClient(exe string) bool {
	if exe == "" {
		return false
	}
	s, ok := verdict.SenderOf(exe)
	return ok && s.Channel == collector.ChannelRDP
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
