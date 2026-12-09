//go:build linux

package desktop

import (
	"os"
	"testing"
)

func TestXpropValues(t *testing.T) {
	for in, want := range map[string]string{
		"_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3a00007\n": "0x3a00007",
		"_NET_WM_PID(CARDINAL) = 4242\n":                      "4242",
		"_NET_WM_PID:  not found.\n":                          "",
		"":                                                    "",
	} {
		if got := lastField(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if Foreground(nil) != "" {
		t.Fatal("a foreground app without a display")
	}
}

// On a machine with a desktop (this test's own session, when it has one),
// the session of the person running the test is found, with its display.
func TestTheRunningDesktopSessionIsFound(t *testing.T) {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		t.Skip("no desktop session here")
	}
	me := os.Getuid()
	for _, s := range Sessions() {
		if s.UID == me {
			if s.Getenv("DISPLAY") == "" && s.Getenv("WAYLAND_DISPLAY") == "" {
				t.Fatalf("session without a display: %+v", s)
			}
			return
		}
	}
	if me < 1000 {
		t.Skip("system account")
	}
	t.Fatal("this desktop session was not found")
}
