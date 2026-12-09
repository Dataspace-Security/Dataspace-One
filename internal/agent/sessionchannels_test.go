package agent

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// What a copy in a person's session is, by where it was made and where it
// is going.
func TestSessionCopiesByChannel(t *testing.T) {
	for name, c := range map[string]struct {
		m                        sessionipc.Message
		channel, op, kind, where string
	}{
		"plain copy":            {sessionipc.Message{Text: "x", Foreground: "notepad.exe"}, "clipboard", "clipboard_copy", "internal", ""},
		"print screen":          {sessionipc.Message{Image: true, Foreground: "explorer.exe"}, "screenshot", "clipboard_image", "internal", ""},
		"paste into a session":  {sessionipc.Message{Text: "x", Foreground: "notepad.exe", Target: "mstsc.exe"}, "rdp", "paste_out", "external", "remote desktop"},
		"copy from a session":   {sessionipc.Message{Text: "x", Foreground: "msrdc.exe"}, "rdp", "clipboard_copy", "internal", "remote desktop"},
		"copy on an RDP host":   {sessionipc.Message{Text: "x", Foreground: "WINWORD.EXE", Remote: true}, "rdp", "clipboard_copy", "external", "remote desktop client"},
		"copy in a desktop AI":  {sessionipc.Message{Text: "x", Foreground: "ChatGPT.exe"}, "ai_prompt", "clipboard_copy", "internal", ""},
		"target not an RDP app": {sessionipc.Message{Text: "x", Foreground: "notepad.exe", Target: "slack.exe"}, "clipboard", "clipboard_copy", "internal", ""},
	} {
		o := sessionCopyObservation(c.m, "priya")
		if o.Channel != c.channel || o.Operation != c.op || o.Destination.Kind != c.kind || o.Destination.Domain != c.where {
			t.Errorf("%s: %s %s %s %q", name, o.Channel, o.Operation, o.Destination.Kind, o.Destination.Domain)
		}
		if c.m.Image && o.Inline != nil {
			t.Errorf("%s: pixels were sent", name)
		}
	}
}
