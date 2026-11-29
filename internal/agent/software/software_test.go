package software_test

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/software"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// --- Test doubles -----------------------------------------------------------

type fakeLister struct {
	mu    sync.Mutex
	items []software.Item
	err   error
	calls int
}

func (f *fakeLister) List() ([]software.Item, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.items, nil
}

func (f *fakeLister) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakePublisher struct {
	mu       sync.Mutex
	reports  []protocol.SoftwareReport
	err      error
	blockCh  chan struct{}
	unblocks bool
}

func (f *fakePublisher) PublishSoftware(ctx context.Context, report protocol.SoftwareReport) error {
	if f.blockCh != nil {
		select {
		case <-f.blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.reports = append(f.reports, report)
	return nil
}

func (f *fakePublisher) received() []protocol.SoftwareReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]protocol.SoftwareReport, len(f.reports))
	copy(out, f.reports)
	return out
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// --- Tests -------------------------------------------------------------

// The first collection happens immediately, not after the first interval: a
// freshly enrolled device should show up in the fleet's software inventory
// the same day.
func TestTheFirstReportIsImmediate(t *testing.T) {
	lister := &fakeLister{items: []software.Item{{Name: "Notepad++", Version: "8.6"}}}
	pub := &fakePublisher{}
	r := software.New(software.Options{
		Lister: lister, Publisher: pub, Log: discardLog(),
		Interval: time.Hour, // long enough that a second tick would fail the test
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	deadline := time.After(time.Second)
	for len(pub.received()) == 0 {
		select {
		case <-deadline:
			t.Fatal("no report was sent within a second of starting")
		case <-time.After(10 * time.Millisecond):
		}
	}

	cancel()
	<-done

	reports := pub.received()
	if len(reports) != 1 {
		t.Fatalf("got %d reports, want 1", len(reports))
	}
	if len(reports[0].Items) != 1 || reports[0].Items[0].Name != "Notepad++" {
		t.Errorf("report items = %+v, want the one listed item", reports[0].Items)
	}
}

// A Lister error is counted and logged, not fatal to the loop -- the next
// tick tries again.
func TestAListerErrorIsCountedNotFatal(t *testing.T) {
	lister := &fakeLister{err: errors.New("registry unavailable")}
	pub := &fakePublisher{}
	r := software.New(software.Options{
		Lister: lister, Publisher: pub, Log: discardLog(), Interval: 10 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r.Run(ctx)

	stats := r.Stats()
	if stats.Errors == 0 {
		t.Error("a lister error was not counted")
	}
	if len(pub.received()) != 0 {
		t.Error("a report was published despite the lister failing")
	}
	if lister.callCount() < 2 {
		t.Errorf("lister called %d times, want at least 2 -- a failure must not stop the loop", lister.callCount())
	}
}

// A Publisher error is counted the same way, and does not stop the loop
// either: the next interval tries again with a fresh list.
func TestAPublisherErrorIsCountedNotFatal(t *testing.T) {
	lister := &fakeLister{items: []software.Item{{Name: "Git"}}}
	pub := &fakePublisher{err: errors.New("control plane unreachable")}
	r := software.New(software.Options{
		Lister: lister, Publisher: pub, Log: discardLog(), Interval: 10 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r.Run(ctx)

	stats := r.Stats()
	if stats.Errors == 0 {
		t.Error("a publish error was not counted")
	}
	if stats.Reports != 0 {
		t.Errorf("reports = %d, want 0 -- publishing failed every time", stats.Reports)
	}
}

// Stats reflects a successful run: a non-zero report count, no errors, and a
// recent LastRun.
func TestStatsAfterASuccessfulReport(t *testing.T) {
	lister := &fakeLister{items: []software.Item{{Name: "Go", Version: "1.27"}}}
	pub := &fakePublisher{}
	now := time.Now().UTC()
	r := software.New(software.Options{
		Lister: lister, Publisher: pub, Log: discardLog(),
		Interval: time.Hour, Now: func() time.Time { return now },
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go r.Run(ctx)

	deadline := time.After(time.Second)
	for r.Stats().Reports == 0 {
		select {
		case <-deadline:
			t.Fatal("report count never became non-zero")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()

	stats := r.Stats()
	if stats.Errors != 0 {
		t.Errorf("errors = %d, want 0", stats.Errors)
	}
	// LastRun is stored as unix seconds (matching every other health
	// timestamp in this agent), so it is compared at that resolution.
	if !stats.LastRun.Equal(now.Truncate(time.Second)) {
		t.Errorf("LastRun = %v, want %v", stats.LastRun, now.Truncate(time.Second))
	}
}

// Run returns promptly when ctx is cancelled mid-publish -- the same shutdown
// requirement every other agent loop has: the service manager kills a process
// that does not stop on its own.
func TestRunStopsOnCancellation(t *testing.T) {
	lister := &fakeLister{items: []software.Item{{Name: "Slow"}}}
	pub := &fakePublisher{blockCh: make(chan struct{})} // never unblocked
	r := software.New(software.Options{
		Lister: lister, Publisher: pub, Log: discardLog(), Interval: time.Hour,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	time.Sleep(20 * time.Millisecond) // let it enter the blocked publish
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop within 2s of cancellation")
	}
}

// A misconfigured Reporter -- missing its Lister or Publisher -- logs and
// returns rather than panicking three lines into a background goroutine.
func TestMisconfiguredReporterDoesNotPanic(t *testing.T) {
	r := software.New(software.Options{Log: discardLog(), Interval: time.Millisecond})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not return for a misconfigured reporter")
	}
}

// The zero-item case -- nothing installed, or a lister that legitimately
// found nothing -- still produces a report rather than being skipped as
// "nothing to send". An empty inventory is itself informative to the server,
// which is what lets it retire everything it previously held for the device.
func TestAnEmptyListStillReports(t *testing.T) {
	lister := &fakeLister{items: nil}
	pub := &fakePublisher{}
	r := software.New(software.Options{
		Lister: lister, Publisher: pub, Log: discardLog(), Interval: time.Hour,
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go r.Run(ctx)

	deadline := time.After(time.Second)
	for len(pub.received()) == 0 {
		select {
		case <-deadline:
			t.Fatal("no report was sent for an empty list")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()

	if got := pub.received()[0].Items; len(got) != 0 {
		t.Errorf("items = %+v, want empty", got)
	}
}

// DefaultLister is never nil on any platform this agent builds for: every
// platform has one, even if the portable build's does nothing yet.
func TestDefaultListerIsNeverNil(t *testing.T) {
	if software.DefaultLister() == nil {
		t.Fatal("DefaultLister() returned nil")
	}
}

// RunNow (the console's "Scan now") makes a running reporter collect again
// without waiting for its interval.
func TestRunNowCollectsAgainBeforeTheInterval(t *testing.T) {
	lister := &fakeLister{items: []software.Item{{Name: "Zoom", Version: "6.2.11"}}}
	pub := &fakePublisher{}
	r := software.New(software.Options{Lister: lister, Publisher: pub, Log: discardLog(), Interval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	wait := func(n int) {
		deadline := time.After(2 * time.Second)
		for len(pub.received()) < n {
			select {
			case <-deadline:
				t.Fatalf("got %d reports, want %d", len(pub.received()), n)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	wait(1)
	if !r.RunNow() {
		t.Fatal("RunNow refused on a configured reporter")
	}
	wait(2)
	var nilReporter *software.Reporter
	if nilReporter.RunNow() {
		t.Fatal("RunNow on a nil reporter claimed to run")
	}
}
