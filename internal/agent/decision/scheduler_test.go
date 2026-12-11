package decision

import (
	"context"
	"errors"
	"testing"
)

func TestPrioritySchedulerIsolationAndYield(t *testing.T) {
	sched := NewPriorityScheduler(SchedulerConfig{
		FastPathSlots: 2,
		DIUDIMSlots:   2,
		DARSlots:      1,
	})

	// Fill DAR slot completely.
	relDAR, err := sched.Acquire(context.Background(), LaneDAR)
	if err != nil {
		t.Fatalf("acquire DAR failed: %v", err)
	}
	defer relDAR()

	// FastPath and DIU/DIM must still acquire immediately without waiting on DAR.
	relFast, err := sched.Acquire(context.Background(), LaneFastPath)
	if err != nil {
		t.Fatalf("acquire FastPath while DAR busy failed: %v", err)
	}
	relFast()

	relDIU, err := sched.Acquire(context.Background(), LaneDIUDIM)
	if err != nil {
		t.Fatalf("acquire DIU/DIM while DAR busy failed: %v", err)
	}
	relDIU()

	// Simulate queued real-time work causing DAR to defer.
	sched.realtimeQueued.Store(1)
	if _, err := sched.Acquire(context.Background(), LaneDAR); !errors.Is(err, ErrDARDeferred) {
		t.Fatalf("expected ErrDARDeferred when real-time queued, got %v", err)
	}
	sched.realtimeQueued.Store(0)
}

func TestEnforcementCapabilityMatrix(t *testing.T) {
	for _, osName := range []string{"windows", "darwin", "linux"} {
		caps := EnforcementCapabilityMatrix(osName)
		if len(caps) == 0 {
			t.Fatalf("expected non-empty capabilities for %s", osName)
		}
	}
}
