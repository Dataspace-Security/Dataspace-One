//go:build linux

package throttle

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSessionIdleReadsLogind(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cases := []struct {
		props string
		idle  time.Duration
		ok    bool
	}{
		{"Class=user\nActive=yes\nRemote=no\nIdleHint=no\nIdleSinceHint=0\n", 0, true},
		{"Class=user\nActive=yes\nRemote=no\nIdleHint=yes\nIdleSinceHint=" +
			strconv.FormatInt(now.Add(-7*time.Minute).UnixMicro(), 10) + "\n", 7 * time.Minute, true},
		{"Class=greeter\nActive=yes\nRemote=no\nIdleHint=no\n", 0, false},
		{"Class=user\nActive=no\nRemote=no\nIdleHint=no\n", 0, false},
		{"Class=user\nActive=yes\nRemote=yes\nIdleHint=no\n", 0, false},
	}
	for i, c := range cases {
		idle, ok := sessionIdle(c.props, now)
		if ok != c.ok || idle != c.idle {
			t.Errorf("case %d: got %v %v, want %v %v", i, idle, ok, c.idle, c.ok)
		}
	}
}

func TestNetworkManagerMetered(t *testing.T) {
	for out, want := range map[string]bool{
		"u 1\n": true, "u 3\n": true, "u 2\n": false, "u 4\n": false, "u 0\n": false, "": false, "s x": false,
	} {
		if got := nmMetered(out); got != want {
			t.Errorf("%q: %v, want %v", out, got, want)
		}
	}
}

// Background mode lowers the calling thread, and only it.
func TestEnterBackgroundLowersOnlyItsThread(t *testing.T) {
	before := niceOf(t, "self")
	var inside int
	RunInBackground(func() {
		inside = niceOf(t, "thread-self")
	})
	if inside != 19 {
		t.Fatalf("background thread nice = %d, want 19", inside)
	}
	if after := niceOf(t, "self"); after != before {
		t.Fatalf("main thread nice changed from %d to %d", before, after)
	}
}

// niceOf reads field 19 (nice) of /proc/<which>/stat.
func niceOf(t *testing.T, which string) int {
	t.Helper()
	b, err := os.ReadFile("/proc/" + which + "/stat")
	if err != nil {
		t.Skip("no /proc:", err)
	}
	s := string(b)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+2:])
	n, err := strconv.Atoi(f[16])
	if err != nil {
		t.Fatal(err)
	}
	return n
}
