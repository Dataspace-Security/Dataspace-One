package agent

import (
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/tamper"
	"github.com/dataspace-security/dssone/internal/protocol"
)

type fakeSessions struct {
	mu       sync.Mutex
	active   []userSession
	launched []uint32
}

func (f *fakeSessions) Active() ([]userSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]userSession(nil), f.active...), nil
}
func (f *fakeSessions) Launch(id uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.launched = append(f.launched, id)
	return nil
}
func (f *fakeSessions) takeLaunched() []uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := f.launched
	f.launched = nil
	return l
}

func newWatchForTest() (*sessionWatch, *fakeSessions, *[]string, *time.Time) {
	plat := &fakeSessions{}
	var reports []string
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	w := newSessionWatch(plat, func(d string) { reports = append(reports, d) }, slog.Default())
	w.now = func() time.Time { return now }
	return w, plat, &reports, &now
}

// Sessions open when the service starts get a helper at once; a later
// sign-in is left to the Run entry for the grace period.
func TestOpenSessionsGetAHelperAtOnce(t *testing.T) {
	w, plat, reports, now := newWatchForTest()
	plat.active = []userSession{{1, `CORP\priya`}, {2, `CORP\arjun`}}
	w.reconcile()
	if l := plat.takeLaunched(); len(l) != 2 {
		t.Fatalf("launched %v at start", l)
	}
	release1 := w.connected(1)
	_ = w.connected(2)
	defer release1()

	plat.active = append(plat.active, userSession{3, `CORP\meera`})
	w.reconcile()
	if l := plat.takeLaunched(); len(l) != 0 {
		t.Fatalf("a new sign-in was started before the Run entry had a chance: %v", l)
	}
	*now = now.Add(helperGrace + time.Second)
	w.reconcile()
	if l := plat.takeLaunched(); len(l) != 1 || l[0] != 3 {
		t.Fatalf("launched %v after the grace", l)
	}
	if len(*reports) != 0 {
		t.Fatalf("reports %q", *reports)
	}
}

// A helper ended while its person is signed in is reported once and
// restarted.
func TestAnEndedHelperIsReportedAndRestarted(t *testing.T) {
	w, plat, reports, now := newWatchForTest()
	plat.active = []userSession{{1, `CORP\priya`}}
	w.reconcile()
	plat.takeLaunched()
	release := w.connected(1)
	w.reconcile()
	release()
	w.reconcile() // first seen gone: could be a sign-out in progress
	if len(*reports) != 0 || len(plat.takeLaunched()) != 0 {
		t.Fatal("acted on a helper gone for no time at all")
	}
	*now = now.Add(30 * time.Second)
	w.reconcile()
	if l := plat.takeLaunched(); len(l) != 1 {
		t.Fatalf("not restarted: %v", l)
	}
	if len(*reports) != 1 || !strings.Contains((*reports)[0], `CORP\priya`) || !strings.Contains((*reports)[0], "stopped") {
		t.Fatalf("reports %q", *reports)
	}
	// Reconnects: nothing more is said.
	release = w.connected(1)
	*now = now.Add(time.Minute)
	w.reconcile()
	if len(*reports) != 1 || len(plat.takeLaunched()) != 0 {
		t.Fatalf("after reconnect: %q", *reports)
	}
	release()
}

// A helper the service started that never connects is reported once, and
// starting it is retried each grace period.
func TestAHelperThatNeverConnectsIsReportedOnce(t *testing.T) {
	w, plat, reports, now := newWatchForTest()
	plat.active = []userSession{{4, `CORP\dev`}}
	w.reconcile()
	plat.takeLaunched()
	*now = now.Add(30 * time.Second)
	w.reconcile()
	if len(*reports) != 0 || len(plat.takeLaunched()) != 0 {
		t.Fatal("acted inside the grace period")
	}
	for i := 0; i < 3; i++ {
		*now = now.Add(helperGrace + time.Second)
		w.reconcile()
		if l := plat.takeLaunched(); len(l) != 1 {
			t.Fatalf("round %d: launched %v", i, l)
		}
	}
	if len(*reports) != 1 || !strings.Contains((*reports)[0], "did not connect") {
		t.Fatalf("reports %q", *reports)
	}
}

// Signing out is not tampering.
func TestSigningOutIsNotReported(t *testing.T) {
	w, plat, reports, now := newWatchForTest()
	plat.active = []userSession{{1, `CORP\priya`}}
	w.reconcile()
	release := w.connected(1)
	release()
	w.reconcile() // the helper exits a moment before the session goes
	plat.active = nil
	*now = now.Add(5 * time.Minute)
	w.reconcile()
	if len(*reports) != 0 || len(w.sessions) != 0 {
		t.Fatalf("reports %q, sessions %d", *reports, len(w.sessions))
	}
}

// The report is queued for the next heartbeat, as a session_helper_missing
// tamper report, and kept within the server's 500-character limit.
func TestTheHelperReportIsQueuedForTheHeartbeat(t *testing.T) {
	a, _, _ := opsAgent(t)
	a.reportSessionHelper(strings.Repeat("x", 600))
	got, err := tamper.PendingReports(a.cfg.DataDir)
	if err != nil || len(got) != 1 {
		t.Fatalf("pending %v %v", got, err)
	}
	if got[0].Kind != protocol.TamperSessionHelper || len(got[0].Detail) != 500 {
		t.Fatalf("report %s, %d chars", got[0].Kind, len(got[0].Detail))
	}
}
