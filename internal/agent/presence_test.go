package agent

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

func TestServerIntervalIsClampedAndOverridesConfig(t *testing.T) {
	a := &Agent{cfg: config.Config{HeartbeatInterval: time.Minute}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if got := a.heartbeatEvery(); got != time.Minute {
		t.Fatalf("configured: %v", got)
	}
	a.adoptServerInterval(0) // a server that predates the field
	if got := a.heartbeatEvery(); got != time.Minute {
		t.Fatalf("no request: %v", got)
	}
	a.adoptServerInterval(180)
	if got := a.heartbeatEvery(); got != 3*time.Minute {
		t.Fatalf("asked for 180s: %v", got)
	}
	a.adoptServerInterval(5)
	if got := a.heartbeatEvery(); got != minHeartbeatInterval {
		t.Fatalf("asked for 5s: %v", got)
	}
	a.adoptServerInterval(86400)
	if got := a.heartbeatEvery(); got != maxHeartbeatInterval {
		t.Fatalf("asked for a day: %v", got)
	}
}

func TestDefaultHeartbeatIsThreeMinutes(t *testing.T) {
	if d := config.Default().HeartbeatInterval; d != 3*time.Minute {
		t.Fatalf("default = %v", d)
	}
}

// TestGoodbyeHoldsOrdinaryBeatsBriefly: after a goodbye the loop holds its
// beats so the server is not told the machine is up again, but only for a
// bounded time -- a resume notice that never comes must not silence it.
func TestGoodbyeHoldsOrdinaryBeatsBriefly(t *testing.T) {
	a := &Agent{}
	now := time.Now()
	if a.holdingBeats(now) {
		t.Fatal("holding with no goodbye")
	}
	a.departedAt.Store(now.UnixNano())
	if !a.holdingBeats(now.Add(time.Second)) {
		t.Fatal("not holding just after a goodbye")
	}
	if a.holdingBeats(now.Add(goodbyeHold + time.Second)) {
		t.Fatal("still holding past the bound")
	}
}

func TestNudgeNeverBlocks(t *testing.T) {
	a := &Agent{beatNow: make(chan struct{}, 1)}
	a.nudgeHeartbeat()
	a.nudgeHeartbeat() // full: dropped, not blocked
	if len(a.beatNow) != 1 {
		t.Fatalf("queued %d", len(a.beatNow))
	}
}
