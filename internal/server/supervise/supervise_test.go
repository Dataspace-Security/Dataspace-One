package supervise

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
)

func TestLoopRecoversAPanicAndRestarts(t *testing.T) {
	reg := metrics.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	runs := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		Loop(ctx, log, reg, "test_worker", func(context.Context) {
			runs++
			if runs == 1 {
				panic("boom")
			}
			// The second run returns normally, which ends the loop.
		})
	}()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("loop did not restart after the panic")
	}
	if runs != 2 {
		t.Fatalf("runs = %d, want 2 (one panic, one restart)", runs)
	}
	if out := reg.Render(); !strings.Contains(out, WorkerPanics) || !strings.Contains(out, `worker="test_worker"`) {
		t.Fatalf("panic not counted:\n%s", out)
	}
}

func TestLoopStopsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runs := 0
	Loop(ctx, nil, nil, "x", func(context.Context) { runs++; panic("again") })
	if runs != 1 {
		t.Fatalf("runs = %d, want 1: a cancelled loop is not restarted", runs)
	}
}

func TestRecoverKeepsTheCallerGoing(t *testing.T) {
	pass := func() (ok bool) {
		defer Recover(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, "x")
		panic("one bad pass")
	}
	pass() // must not propagate
}
