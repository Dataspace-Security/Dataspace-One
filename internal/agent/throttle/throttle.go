// Package throttle keeps the agent's background work out of the user's way.
//
// PRD Part L sets the agent's budget: under 2% CPU in steady state, under
// 15% of one core while it scans, under 200 MB resident. The decision path
// is fast because it has to be (a person is waiting on it); everything else
// the agent does -- the discovery scan above all, and large downloads --
// can wait, and this package is how it waits:
//
//   - Limiter is a duty cycle. Background work calls Pace between units of
//     work; Pace sleeps whenever the whole process has used more than its
//     share of one core since the window began. It counts the process, not
//     the caller, so a scan also yields to a burst of inline decisions.
//   - LowerProcessPriority and RunInBackground ask the operating system to
//     prefer everything else: the agent runs below normal priority, and a
//     scan runs on a thread in the OS's background mode (lowest CPU and I/O
//     priority) that is thrown away when the scan ends.
//   - Gate says when background work should not run at all: on battery, or
//     while someone is using the machine (with a cap, so a machine that is in
//     use all day still gets scanned, slowly).
//   - Metered says when the network is one the user pays for by the byte, so
//     large downloads wait for a better one.
//
// Every platform probe here fails towards "carry on": an unknown idle time
// is treated as idle, an unknown network as unmetered. The duty cycle and
// priorities still apply, so the worst an unreadable probe does is let a
// throttled scan run, never stop protection or reporting.
package throttle

import (
	"context"
	"runtime"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/procstat"
)

// init pins the main goroutine to the main thread (package initialisation
// runs there, locked), so that RunInBackground can never be handed the main
// thread to lower; see RunInBackground. The main goroutine of the agent and
// of a test binary spends its life blocked, so this costs one idle thread.
func init() { runtime.LockOSThread() }

// Shares of one core.
const (
	// SteadyShare is the PRD's steady-state budget for the whole agent.
	SteadyShare = 0.02
	// ScanShare is the PRD's budget while a scan runs.
	ScanShare = 0.15
	// DefaultScanShare is what the discovery scan's limiter aims for: two
	// thirds of ScanShare, so the inline decisions, uploads and heartbeats
	// that run beside a scan fit in the budget too.
	DefaultScanShare = 0.10
)

// Limiter holds a process to a share of one core over a sliding window.
type Limiter struct {
	share  float64
	window time.Duration
	// maxSleep bounds one pause, so a cancelled context or a clock change is
	// noticed promptly.
	maxSleep time.Duration

	cpu   func() (time.Duration, bool)
	now   func() time.Time
	sleep func(context.Context, time.Duration)

	mu       sync.Mutex
	started  bool
	startCPU time.Duration
	startAt  time.Time
}

// NewLimiter returns a limiter for share of one core (0.10 is a tenth of a
// core), measured over a window of ten seconds.
func NewLimiter(share float64) *Limiter {
	if share <= 0 || share > 1 {
		share = DefaultScanShare
	}
	return &Limiter{
		share: share, window: 10 * time.Second, maxSleep: 30 * time.Second,
		cpu: processCPU, now: time.Now, sleep: sleepCtx,
	}
}

func processCPU() (time.Duration, bool) {
	s, err := procstat.Self()
	if err != nil {
		return 0, false
	}
	return s.CPU, true
}

func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Pace blocks until the process's CPU use since the window began is at most
// the limiter's share of the wall time that has passed. Call it between units
// of background work: after each file a scan reads, for instance.
//
// A platform where the process's CPU time cannot be read is not paced: the
// priorities and the scanner's byte-rate ceiling still apply.
func (l *Limiter) Pace(ctx context.Context) {
	used, ok := l.cpu()
	if !ok {
		return
	}
	l.mu.Lock()
	now := l.now()
	if !l.started {
		l.started, l.startCPU, l.startAt = true, used, now
		l.mu.Unlock()
		return
	}
	spent := used - l.startCPU
	elapsed := now.Sub(l.startAt)
	// The wall time that much CPU is allowed to take, at the share.
	allowed := time.Duration(float64(spent) / l.share)
	wait := min(allowed-elapsed, l.maxSleep)
	if wait <= 0 && elapsed >= l.window {
		// Under budget over a whole window: start a new one, so an idle hour
		// does not bank credit for a burst at full speed afterwards.
		l.startCPU, l.startAt = used, now
	}
	l.mu.Unlock()
	if wait > 0 {
		l.sleep(ctx, wait)
	}
}

// Gate decides whether background work should run now.
type Gate struct {
	// OnBattery reports battery power. Nil: never on battery.
	OnBattery func() bool
	// IdleFor reports how long since someone last used the machine (keyboard
	// or mouse), and whether that could be read. Nil: unknown.
	IdleFor func() (time.Duration, bool)
	// ActiveWithin: input this recent means someone is using the machine.
	ActiveWithin time.Duration
	// MaxDefer caps how long user activity holds background work back. A
	// machine in use all day would otherwise never be scanned; past the cap
	// the work runs anyway, at its throttled rate and background priority.
	// Battery is not capped: the PRD says no background scan on battery.
	MaxDefer time.Duration

	Now func() time.Time

	mu            sync.Mutex
	deferredSince time.Time
}

// Defaults for Gate.
const (
	DefaultActiveWithin = 2 * time.Minute
	DefaultMaxDefer     = 4 * time.Hour
)

// Busy reports whether background work should pause.
func (g *Gate) Busy() bool {
	if g.OnBattery != nil && g.OnBattery() {
		return true
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	within, limit := g.ActiveWithin, g.MaxDefer
	if within <= 0 {
		within = DefaultActiveWithin
	}
	if limit <= 0 {
		limit = DefaultMaxDefer
	}
	active := false
	if g.IdleFor != nil {
		if idle, ok := g.IdleFor(); ok && idle < within {
			active = true
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !active {
		g.deferredSince = time.Time{}
		return false
	}
	t := now()
	if g.deferredSince.IsZero() {
		g.deferredSince = t
	}
	return t.Sub(g.deferredSince) < limit
}

// cached wraps a probe so it runs at most once per interval: several of them
// start a process (loginctl, ioreg, busctl), which a scanner checking between
// files must not do every time.
func cached[T any](every time.Duration, probe func() T) func() T {
	var mu sync.Mutex
	var at time.Time
	var last T
	return func() T {
		mu.Lock()
		defer mu.Unlock()
		if at.IsZero() || time.Since(at) >= every {
			last = probe()
			at = time.Now()
		}
		return last
	}
}

type idleReading struct {
	idle time.Duration
	ok   bool
	at   time.Time
}

// IdleFor reports how long since the machine's interactive user last pressed
// a key or moved the mouse, read at most every 30 seconds. ok is false when
// the platform cannot say.
var IdleFor = func() func() (time.Duration, bool) {
	read := cached(30*time.Second, func() idleReading {
		d, ok := idleTime()
		return idleReading{d, ok, time.Now()}
	})
	return func() (time.Duration, bool) {
		r := read()
		if !r.ok {
			return 0, false
		}
		// Idle time grows while the cache holds the reading.
		return r.idle + time.Since(r.at), true
	}
}()

// Metered reports whether the machine's current internet connection is
// metered -- a mobile hotspot, a connection marked metered by the user -- read
// at most once a minute. False when the platform cannot say.
var Metered = cached(time.Minute, func() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return metered(ctx)
})

// LowerProcessPriority runs the whole agent below normal CPU priority, so
// that under contention the user's applications come first. Moderate on
// purpose: an inline decision is something a person waits on, so the process
// is one step down (Windows BELOW_NORMAL, nice 5), not idle priority. The
// scan's own thread goes further (RunInBackground).
func LowerProcessPriority() error { return lowerProcessPriority() }

// RunInBackground runs fn on a dedicated OS thread in the platform's
// background mode -- lowest CPU priority and, where the OS has it, lowest I/O
// priority -- and returns when fn does. The thread is never handed back to
// the Go scheduler: fn's goroutine ends while still locked to it, so the
// runtime discards the thread and no other goroutine inherits its priority.
// Work fn hands to other goroutines runs at the process's priority.
//
// The one thread that is not discarded that way is the process's main
// thread: the runtime parks it instead, still at background priority, and
// threads the runtime later starts from it would inherit that. init below
// keeps the main goroutine on the main thread for the life of the process,
// which keeps every other goroutine -- this one included -- off it.
func RunInBackground(fn func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		_ = enterBackground()
		fn()
		// Deliberately no unlock: see above.
	}()
	<-done
}
