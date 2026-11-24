package agent

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

// stubFilterPort replaces the driver-port seam and counts calls.
func stubFilterPort(t *testing.T, run func(context.Context, *verdict.Server, verdict.FilterPortOptions) error) *atomic.Int32 {
	t.Helper()
	orig := runFilterPort
	t.Cleanup(func() { runFilterPort = orig })
	var calls atomic.Int32
	runFilterPort = func(ctx context.Context, s *verdict.Server, o verdict.FilterPortOptions) error {
		calls.Add(1)
		return run(ctx, s, o)
	}
	return &calls
}

// The driver is loaded and connected only in enforce mode: a monitor-mode
// machine never has it in its kernel.
func TestOnlyEnforceModeConnectsTheDriver(t *testing.T) {
	for mode, want := range map[config.Mode]int32{config.ModeMonitor: 0, config.ModeEnforce: 1} {
		stubShimSeams(t, func() error { return nil })
		calls := stubFilterPort(t, func(context.Context, *verdict.Server, verdict.FilterPortOptions) error {
			return verdict.ErrNoShim
		})
		shimTestAgent(mode).shimLoop(context.Background())
		if got := calls.Load(); got != want {
			t.Errorf("%s: driver port started %d times, want %d", mode, got, want)
		}
	}
}

func TestAPanickingDriverLoopDoesNotStopTheAgent(t *testing.T) {
	stubShimSeams(t, func() error { return nil })
	stubFilterPort(t, func(context.Context, *verdict.Server, verdict.FilterPortOptions) error {
		panic("driver loop bug")
	})
	shimTestAgent(config.ModeEnforce).shimLoop(context.Background()) // must return, not crash
}

// blockingPort is a connected driver that never sends anything; gone simulates
// the driver unloading.
type blockingPort struct {
	gone      chan struct{}
	cancelled chan struct{}
	once      sync.Once
}

func (p *blockingPort) GetMessage([]byte) (int, error) {
	select {
	case <-p.gone:
		return 0, errors.New("port disconnected")
	case <-p.cancelled:
		return 0, verdict.ErrPortCancelled
	}
}
func (p *blockingPort) Reply([]byte) error               { return nil }
func (p *blockingPort) Send([]byte, []byte) (int, error) { return 0, errors.New("unsupported") }
func (p *blockingPort) Cancel()                          { p.once.Do(func() { close(p.cancelled) }) }
func (p *blockingPort) Close() error                     { p.Cancel(); return nil }

// The heartbeat reports shim_healthy from ShimAttached. With a driver it must
// be true exactly while the driver is connected, so the console's "can block"
// and the rollout gate see a driver that loaded and then went away.
func TestShimHealthyFollowsTheDriverConnection(t *testing.T) {
	stubShimSeams(t, func() error { return nil })

	port := &blockingPort{gone: make(chan struct{}), cancelled: make(chan struct{})}
	connected := make(chan struct{}, 8)
	var attempts atomic.Int32
	stubFilterPort(t, func(ctx context.Context, s *verdict.Server, o verdict.FilterPortOptions) error {
		o.Retry = time.Millisecond
		o.StatsEvery = -1
		o.Connect = func() (verdict.FilterPort, error) {
			if attempts.Add(1) == 1 {
				connected <- struct{}{}
				return port, nil
			}
			return nil, errors.New("driver not loaded")
		}
		return verdict.RunFilterPort(ctx, s, o)
	})

	a := shimTestAgent(config.ModeEnforce)
	a.shim = verdict.New(verdict.Options{Log: a.log})
	if a.shim.ShimAttached() {
		t.Fatal("attached before anything connected")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.shimLoop(ctx) }()

	<-connected
	waitShim(t, a, true)

	close(port.gone) // the driver unloads
	waitShim(t, a, false)

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shimLoop did not return after cancellation")
	}
}

func waitShim(t *testing.T, a *Agent, want bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for a.shim.ShimAttached() != want {
		if time.Now().After(deadline) {
			t.Fatalf("ShimAttached never became %v", want)
		}
		time.Sleep(time.Millisecond)
	}
}
