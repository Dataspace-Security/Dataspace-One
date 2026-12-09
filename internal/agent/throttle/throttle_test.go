package throttle

import (
	"context"
	"testing"
	"time"
)

// fakeClock drives a Limiter without real time: sleeping advances the clock,
// and work is simulated by advancing CPU and wall time together.
type fakeClock struct {
	cpu, wall time.Duration
	slept     time.Duration
}

func (f *fakeClock) limiter(share float64) *Limiter {
	l := NewLimiter(share)
	l.cpu = func() (time.Duration, bool) { return f.cpu, true }
	l.now = func() time.Time { return time.Unix(0, 0).Add(f.wall) }
	l.sleep = func(_ context.Context, d time.Duration) { f.wall += d; f.slept += d }
	return l
}

func (f *fakeClock) work(d time.Duration) { f.cpu += d; f.wall += d }

func TestLimiterHoldsTheProcessToItsShare(t *testing.T) {
	f := &fakeClock{}
	l := f.limiter(0.10)
	for i := 0; i < 2000; i++ {
		f.work(5 * time.Millisecond) // a file's worth of work at full speed
		l.Pace(context.Background())
	}
	share := float64(f.cpu) / float64(f.wall)
	if share > 0.105 || share < 0.09 {
		t.Fatalf("CPU share %.3f, want about 0.10 (cpu %v over %v)", share, f.cpu, f.wall)
	}
}

func TestLimiterDoesNotSleepUnderBudget(t *testing.T) {
	f := &fakeClock{}
	l := f.limiter(0.10)
	for i := 0; i < 100; i++ {
		f.cpu += time.Millisecond
		f.wall += time.Second // mostly waiting on the disk
		l.Pace(context.Background())
	}
	if f.slept != 0 {
		t.Fatalf("slept %v while using 0.1%% of a core", f.slept)
	}
}

// An idle stretch must not bank credit: the window restarts once a whole
// window has passed under budget, so the next burst is paced at once.
func TestLimiterBanksNoCreditFromIdleTime(t *testing.T) {
	f := &fakeClock{}
	l := f.limiter(0.10)
	l.Pace(context.Background())
	f.wall += time.Hour
	l.Pace(context.Background())
	f.work(time.Second)
	l.Pace(context.Background())
	if f.slept < 8*time.Second {
		t.Fatalf("after an idle hour a 1 s burst slept only %v; it should be paced to 10%%", f.slept)
	}
}

// The real thing: a busy loop that calls Pace stays near its share of a core,
// measured by the operating system.
func TestLimiterOnRealCPU(t *testing.T) {
	if testing.Short() {
		t.Skip("takes three seconds")
	}
	start, ok := processCPU()
	if !ok {
		t.Skip("process CPU time is not readable on this platform")
	}
	l := NewLimiter(0.10)
	began := time.Now()
	for time.Since(began) < 3*time.Second {
		spin(2 * time.Millisecond)
		l.Pace(context.Background())
	}
	end, _ := processCPU()
	share := float64(end-start) / float64(time.Since(began))
	t.Logf("busy loop under a 10%% limiter used %.1f%% of a core", share*100)
	if share > 0.15 {
		t.Fatalf("limited loop used %.1f%% of a core, over the PRD's 15%% scan budget", share*100)
	}
}

func spin(d time.Duration) {
	end := time.Now().Add(d)
	x := 0
	for time.Now().Before(end) {
		x++
	}
	_ = x
}

func TestGateBatteryAlwaysPauses(t *testing.T) {
	g := &Gate{OnBattery: func() bool { return true }}
	if !g.Busy() {
		t.Fatal("on battery: not busy")
	}
}

func TestGateUserActivityPausesUpToTheCap(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	idle := 10 * time.Second
	g := &Gate{
		IdleFor:      func() (time.Duration, bool) { return idle, true },
		ActiveWithin: 2 * time.Minute, MaxDefer: 4 * time.Hour,
		Now: func() time.Time { return now },
	}
	if !g.Busy() {
		t.Fatal("someone typed ten seconds ago: not busy")
	}
	now = now.Add(3 * time.Hour)
	if !g.Busy() {
		t.Fatal("three hours of use: should still defer")
	}
	now = now.Add(90 * time.Minute)
	if g.Busy() {
		t.Fatal("past the four-hour cap the work must run, throttled")
	}
	// Once the user steps away the deferral resets.
	idle = 10 * time.Minute
	if g.Busy() {
		t.Fatal("idle ten minutes: busy")
	}
	idle = time.Second
	if !g.Busy() {
		t.Fatal("back at the keyboard after a break: a new deferral should start")
	}
}

func TestGateUnknownIdleIsNotBusy(t *testing.T) {
	g := &Gate{IdleFor: func() (time.Duration, bool) { return 0, false }}
	if g.Busy() {
		t.Fatal("an unreadable idle time must not stop background work")
	}
}

func TestRunInBackgroundRunsAndReturns(t *testing.T) {
	ran := false
	RunInBackground(func() { ran = true })
	if !ran {
		t.Fatal("fn did not run")
	}
}
