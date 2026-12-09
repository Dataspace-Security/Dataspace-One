// Package sessionipc is the channel between the agent, a service, and
// dssone-session, which runs in each signed-in person's own session.
//
// Why: the agent runs as a system service -- in session 0 on Windows, as
// root with no display on Linux and macOS -- and a person's clipboard lives
// in their own desktop session, so the service cannot see or clear it. dssone-session
// is started for every person at sign-in, watches their clipboard, and asks
// the agent about each copy. The agent decides as it does for every channel
// (the person is named by the kernel from the pipe client's token, never by
// the helper), records the event, and answers. On a block the helper clears
// the clipboard, unless something newer was copied meanwhile.
//
// Framing is one JSON object per line, at most MaxMessage bytes.
package sessionipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
)

// PipeName is the channel on Windows.
const PipeName = `\\.\pipe\dataspace-dlp-session`

// SocketName is the channel's socket on Linux and macOS, beside the browser
// channel's.
const SocketName = "session.sock"

// MaxText bounds the clipboard text sent for inspection (as the in-service
// collector did); MaxMessage leaves room for JSON escaping.
const (
	MaxText    = 1 << 20
	MaxMessage = 8 << 20
)

// Message types.
const (
	TypeCopy    = "copy"    // helper -> agent
	TypeVerdict = "verdict" // agent -> helper
	// TypeWatermark tells the helper what to show across the screen
	// (Message.Watermark), or to show nothing; sent when the connection
	// opens and whenever it changes.
	TypeWatermark = "watermark" // agent -> helper
)

// Message is one line either way.
type Message struct {
	Type string `json:"type"`
	// Seq is the clipboard sequence number the copy was read at; the
	// verdict carries it back so the helper clears only that copy.
	Seq uint32 `json:"seq"`

	// copy
	Text string `json:"text,omitempty"`
	// Foreground is the executable that had input focus when the copy was
	// noticed: a desktop AI client makes it an ai_prompt observation.
	Foreground string `json:"foreground,omitempty"`
	// Target is set when the copy is offered again because focus moved to
	// a Remote Desktop client: the executable about to receive a paste
	// into the remote session.
	Target string `json:"target,omitempty"`
	// Remote says the helper's own session is a Remote Desktop session (the
	// person is connected from elsewhere), so whatever is copied can be
	// pasted on the client.
	Remote bool `json:"remote,omitempty"`
	// Image says the clipboard holds an image and no text: a screen capture
	// copied to the clipboard (Print Screen, a snipping tool). Its pixels
	// are not sent.
	Image bool `json:"image,omitempty"`

	// verdict
	Block bool `json:"block,omitempty"`
	// Notice is what to tell the person on a block: the policy author's
	// message when there is one.
	Notice string `json:"notice,omitempty"`

	// watermark: who and which device, shown with the time; empty hides it.
	Watermark string `json:"watermark,omitempty"`
}

// Conn reads and writes messages on one connection.
type Conn struct {
	r *bufio.Reader
	w io.Writer
}

// NewConn wraps rw.
func NewConn(rw io.ReadWriter) *Conn {
	return &Conn{r: bufio.NewReaderSize(rw, 64<<10), w: rw}
}

// ErrTooLarge is a line over MaxMessage.
var ErrTooLarge = errors.New("sessionipc: message too large")

// Read returns the next message.
func (c *Conn) Read() (Message, error) {
	var line []byte
	for {
		part, isPrefix, err := c.r.ReadLine()
		if err != nil {
			return Message{}, err
		}
		line = append(line, part...)
		if len(line) > MaxMessage {
			return Message{}, ErrTooLarge
		}
		if !isPrefix {
			break
		}
	}
	var m Message
	if err := json.Unmarshal(line, &m); err != nil {
		return Message{}, err
	}
	return m, nil
}

// Write sends one message.
func (c *Conn) Write(m Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > MaxMessage {
		return ErrTooLarge
	}
	_, err = c.w.Write(append(b, '\n'))
	return err
}

// Clip trims text to MaxText bytes on a rune boundary.
func Clip(text string) string {
	if len(text) <= MaxText {
		return text
	}
	cut := MaxText
	for cut > 0 && text[cut]&0xC0 == 0x80 {
		cut--
	}
	return text[:cut]
}
