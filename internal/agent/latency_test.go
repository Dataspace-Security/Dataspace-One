package agent

import (
	"testing"
	"time"
)

func TestDecisionWindowP95(t *testing.T) {
	var w decisionWindow
	if ms, n := w.p95(); ms != 0 || n != 0 {
		t.Fatalf("empty: %d %d", ms, n)
	}
	for i := 1; i <= 100; i++ {
		w.add(time.Duration(i) * time.Millisecond)
	}
	if ms, n := w.p95(); ms != 95 || n != 100 {
		t.Fatalf("1..100 ms: p95 %d over %d", ms, n)
	}
	// The ring keeps the latest decisionWindowSize: old slow ones age out.
	for i := 0; i < decisionWindowSize; i++ {
		w.add(300 * time.Microsecond)
	}
	if ms, n := w.p95(); ms != 1 || n != decisionWindowSize {
		t.Fatalf("after refill: p95 %d over %d", ms, n)
	}
}
