package agent

import (
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// Shutdown waits for quarantine/encryption work under way, so its event is
// spooled before the spool closes; the wait is bounded.
func TestWaitActionsWaitsForWorkUnderWay(t *testing.T) {
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var finished atomic.Bool
	a.goAction(func() {
		time.Sleep(50 * time.Millisecond)
		finished.Store(true)
	})
	if !a.waitActions(5 * time.Second) {
		t.Fatal("waitActions timed out")
	}
	if !finished.Load() {
		t.Fatal("waitActions returned before the work finished")
	}

	release := make(chan struct{})
	defer close(release)
	a.goAction(func() { <-release })
	start := time.Now()
	if a.waitActions(30 * time.Millisecond) {
		t.Fatal("waitActions reported done while work was still running")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("waitActions was not bounded")
	}
}

// The sampled app-channel sensor decides at most a few observations at once
// and counts the ones it has to drop.
func TestBoundedEmitDropsWhenFull(t *testing.T) {
	release := make(chan struct{})
	var started, dropped atomic.Int64
	emit := boundedEmit(2, func(collector.Observation) {
		started.Add(1)
		<-release
	}, func() { dropped.Add(1) })
	for i := 0; i < 5; i++ {
		emit(collector.Observation{})
	}
	if dropped.Load() != 3 {
		t.Fatalf("dropped %d, want 3", dropped.Load())
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for started.Load() != 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if started.Load() != 2 {
		t.Fatalf("started %d handlers, want 2", started.Load())
	}
	// Slots free up again once handlers finish.
	done := make(chan struct{})
	emit2 := boundedEmit(1, func(collector.Observation) { close(done) }, func() { t.Error("dropped with a free slot") })
	emit2(collector.Observation{})
	<-done
}

// The open socket lets one user have a few openings in progress, not more,
// without limiting anyone else.
func TestPeerLimiterCapsEachUser(t *testing.T) {
	l := newPeerLimiter(2)
	if !l.acquire("1000") || !l.acquire("1000") {
		t.Fatal("refused within the cap")
	}
	if l.acquire("1000") {
		t.Fatal("allowed a third for the same user")
	}
	if !l.acquire("1001") {
		t.Fatal("another user was limited")
	}
	l.release("1000")
	if !l.acquire("1000") {
		t.Fatal("a released slot was not reusable")
	}
	l.release("1000")
	l.release("1000")
	l.release("1001")
	if len(l.n) != 0 {
		t.Fatalf("counts left behind: %v", l.n)
	}
}
